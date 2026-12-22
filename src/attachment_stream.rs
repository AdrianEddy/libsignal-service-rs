//! Attachments as streams: Signal's attachment encryption a chunk at a time
//! ([`AttachmentEncryptor`], [`AttachmentDecryptor`]), uploads that go on
//! after an interruption ([`UploadSession`], [`upload_stream`]) and downloads
//! that decrypt as the ciphertext arrives ([`download_stream`]).
//!
//! An encrypted attachment is the IV, the plaintext and its zero padding
//! ([`padded_len`]) in AES-256-CBC with PKCS#7's padding, and the HMAC-SHA256
//! of the two, under a 64-byte key: the AES key, then the MAC key. Its digest
//! is the SHA-256 of all of it, and its incremental MAC, if it has one,
//! libsignal's over all of it under the MAC key (Signal-Desktop's
//! `encryptAttachmentV2`).

use std::{
    convert::Infallible,
    fmt,
    future::{poll_fn, Future as _},
    io,
    pin::pin,
    rc::Rc,
    task::Poll,
    time::Duration,
};

use aes::{
    cipher::{
        block_padding::{Padding as _, Pkcs7},
        consts::{U16, U32, U64},
        Array, BlockModeDecrypt as _, BlockModeEncrypt as _, InnerIvInit as _,
        IvState as _,
    },
    Aes256Dec, Aes256Enc,
};
use base64::{prelude::BASE64_STANDARD, Engine as _};
use bytes::{Buf as _, Bytes, BytesMut};
use futures::{
    channel::mpsc,
    future::FutureExt as _,
    stream::{self, LocalBoxStream},
    SinkExt as _, StreamExt as _, TryStreamExt as _,
};
use hmac::{Hmac, KeyInit as _, Mac as _};
use http::{
    header::{CONTENT_RANGE, CONTENT_TYPE, HOST, LOCATION, RANGE},
    HeaderMap, HeaderName, HeaderValue, Method, StatusCode,
};
use libsignal_protocol::incremental_mac::{
    calculate_chunk_size, Incremental, Validating,
};
use sha2::{Digest as _, Sha256};
use url::Url;

use crate::{
    attachment_cipher::{
        ciphertext_len, padded_len, BLOCK_LEN, IV_LEN, MAC_LEN,
    },
    configuration::Endpoint,
    push_service::{
        decimal, get_attachment_upload_form_errors, AttachmentUploadForm,
        HttpAuthOverride, PushService, RangedDownload, RequestBuilder,
        ServiceError, SignalServiceResponse as _,
    },
    transport::{
        Clock, EndpointKind, HttpBody, HttpResponse, TransportError,
        TransportErrorKind,
    },
    websocket::{Identified, SignalWebSocket},
};

type HmacSha256 = Hmac<Sha256>;
type CbcBlock = Array<u8, U16>;

/// How long a transfer waits before it goes on after the first, second and
/// third interruption in a row that moved it no further; the fourth ends it.
/// An interruption after progress goes on at once. Signal-Desktop's TUS
/// upload sleeps through a Fibonacci schedule (`FIBONACCI_TIMEOUTS`) before
/// each of its three retries (`tusResumeUpload`), and its requests wait 1 s
/// before each retry after a network failure (`_retry`): this schedule starts
/// at that second.
const RESUME_DELAYS: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(3),
];

/// The pieces an attachment in memory is read in, and an upload encrypts its
/// padding in (Signal-Desktop's `PADDING_CHUNK_SIZE`).
const PIECE: usize = 64 * 1024;

/// An upload keeps a copy of its encryptor at least this far apart, and at
/// most [`SNAPSHOTS`] of them, to go on from after an interruption.
const SNAPSHOT_SPACING: u64 = 1024 * 1024;
const SNAPSHOTS: u64 = 32;

const TUS_RESUMABLE: HeaderName = HeaderName::from_static("tus-resumable");
const UPLOAD_LENGTH: HeaderName = HeaderName::from_static("upload-length");
const UPLOAD_METADATA: HeaderName = HeaderName::from_static("upload-metadata");
const UPLOAD_OFFSET: HeaderName = HeaderName::from_static("upload-offset");

/// What authenticates an encrypted attachment, as its pointer carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentDigest {
    /// `AttachmentPointer.digest`: the SHA-256 of the whole ciphertext.
    pub digest: [u8; 32],
    pub incremental_mac: Option<IncrementalMac>,
}

/// An attachment's incremental MAC (`AttachmentPointer.incrementalMac` and
/// `chunkSize`): at every `chunk_size` bytes of the ciphertext, and at its
/// end, the HMAC of everything before, as libsignal's
/// [`Incremental`] makes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncrementalMac {
    pub mac: Vec<u8>,
    pub chunk_size: u32,
}

/// What a download is checked against besides its MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrityCheck {
    /// The pointer's digest, of the ciphertext.
    EncryptedDigest([u8; 32]),
    /// The SHA-256 of the plaintext, as a backup's locator gives it.
    PlaintextHash([u8; 32]),
}

/// An [`AttachmentEncryptor`] given another number of plaintext bytes than it
/// was made for: more as soon as they come, fewer at the end.
#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
#[error("{actual} bytes of plaintext for an encryptor made for {expected}")]
pub struct PlaintextLengthMismatch {
    pub expected: u64,
    pub actual: u64,
}

/// An incremental MAC without a chunk size, or not made of whole MACs
/// ([`AttachmentDecryptor::new`]).
#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
#[error("invalid incremental MAC")]
pub struct InvalidIncrementalMac;

/// Why an [`AttachmentDecryptor`] refused an attachment, in the order it
/// checks: the attachment isn't the one its pointer describes.
#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentDecryptError {
    /// More ciphertext than the attachment's size allows
    /// ([`AttachmentDecryptor::ciphertext_limit`]): at least `length` bytes.
    #[error(
        "a ciphertext of at least {length} bytes, past the {limit} its \
         attachment's size allows"
    )]
    CiphertextTooLong { limit: u64, length: u64 },
    /// A chunk of the incremental MAC doesn't verify. `offset` is how much of
    /// the plaintext verified: every byte before it did, and the failing
    /// chunk's ciphertext reaches into the AES block that starts there; at
    /// most the attachment's size, for a chunk of its padding.
    #[error("incremental MAC verification error at plaintext byte {offset}")]
    ChunkMacError { offset: u64 },
    #[error("MAC verification error")]
    MacError,
    #[error("the ciphertext's digest isn't the attachment's")]
    DigestMismatch,
    #[error("Padding verification error")]
    PaddingError,
    /// A plaintext shorter than the attachment's size: its pointer says more
    /// than the attachment holds.
    #[error("{plaintext} bytes of plaintext for an attachment of {size}")]
    PlaintextTooShort { size: u64, plaintext: u64 },
    #[error("the plaintext's hash isn't the attachment's")]
    PlaintextHashMismatch,
}

/// Whether an [`AttachmentEncryptor`] makes an incremental MAC
/// ([`AttachmentDigest::incremental_mac`]) beside the attachment's MAC.
/// Signal's clients give one to `video/mp4` only (Signal-Desktop's
/// `supportsIncrementalMac`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WithIncrementalMac {
    No,
    Yes,
}

/// Encrypts an attachment a chunk at a time into what
/// [`encrypt_in_place`](crate::attachment_cipher::encrypt_in_place) makes of
/// it padded to [`padded_len`], and computes its [`AttachmentDigest`].
///
/// The plaintext goes in through [`update`](Self::update), then its zero
/// padding through [`pad`](Self::pad) in pieces as bounded as the
/// plaintext's, and [`finish`](Self::finish) ends the ciphertext with the
/// padding left, PKCS#7's block and the MAC. It is made for an exact
/// plaintext length, which its padding and its incremental MAC's chunk size
/// depend on. A clone goes on from the same point.
#[derive(Clone)]
pub struct AttachmentEncryptor {
    aes: Aes256Enc,
    /// The IV until the first block, then the last block encrypted.
    chain: CbcBlock,
    mac: HmacSha256,
    digest: Sha256,
    chunk_macs: Option<ChunkMacs>,
    /// The padded plaintext short of a block.
    partial: [u8; BLOCK_LEN],
    partial_len: usize,
    plaintext_len: u64,
    /// The plaintext taken so far.
    consumed: u64,
    /// The zero padding not taken yet.
    padding: u64,
    /// The ciphertext given out so far.
    emitted: u64,
}

/// What an [`AttachmentEncryptor`] takes next: plaintext, or this many bytes
/// of its zero padding.
#[derive(Clone, Copy)]
enum Input<'a> {
    Plaintext(&'a [u8]),
    Padding(usize),
}

#[derive(Clone)]
struct ChunkMacs {
    incremental: Incremental<HmacSha256>,
    mac: Vec<u8>,
    chunk_size: u32,
}

impl ChunkMacs {
    fn new(mac: HmacSha256, ciphertext_len: u64) -> Self {
        let chunk_size = calculate_chunk_size::<Sha256>(
            usize::try_from(ciphertext_len).unwrap_or(usize::MAX),
        );
        Self {
            incremental: Incremental::new(mac, chunk_size),
            mac: Vec::new(),
            chunk_size: u32::try_from(chunk_size)
                .expect("libsignal's chunks are at most 2 MiB"),
        }
    }

    fn update(&mut self, ciphertext: &[u8]) {
        for mac in self.incremental.update(ciphertext) {
            self.mac.extend_from_slice(&mac);
        }
    }

    fn finish(mut self) -> IncrementalMac {
        self.mac.extend_from_slice(&self.incremental.finalize());
        IncrementalMac {
            mac: self.mac,
            chunk_size: self.chunk_size,
        }
    }
}

impl AttachmentEncryptor {
    /// Encrypts `plaintext_len` bytes under `key` and `iv`, with an
    /// incremental MAC or without.
    pub fn new(
        key: &[u8; 64],
        iv: [u8; 16],
        plaintext_len: u64,
        incremental_mac: WithIncrementalMac,
    ) -> Self {
        let key: &Array<u8, U64> = key.into();
        let (aes_key, mac_key) = key.split_ref::<U32>();
        let mac = HmacSha256::new_from_slice(mac_key)
            .expect("HMAC takes a key of any length");
        let chunk_macs = match incremental_mac {
            WithIncrementalMac::No => None,
            WithIncrementalMac::Yes => {
                Some(ChunkMacs::new(mac.clone(), ciphertext_len(plaintext_len)))
            },
        };
        Self {
            aes: Aes256Enc::new(aes_key),
            chain: iv.into(),
            chunk_macs,
            mac,
            digest: Sha256::new(),
            partial: [0; BLOCK_LEN],
            partial_len: 0,
            plaintext_len,
            consumed: 0,
            padding: padded_len(plaintext_len) - plaintext_len,
            emitted: 0,
        }
    }

    pub fn plaintext_len(&self) -> u64 {
        self.plaintext_len
    }

    /// The ciphertext's length: [`ciphertext_len`] of the plaintext's.
    pub fn ciphertext_len(&self) -> u64 {
        ciphertext_len(self.plaintext_len)
    }

    /// The zero padding [`pad`](Self::pad) hasn't taken yet.
    pub fn padding_left(&self) -> u64 {
        self.padding
    }

    /// Encrypts the next plaintext and returns the ciphertext ready: whole
    /// blocks, after the IV the first time. More plaintext than the encryptor
    /// was made for is a [`PlaintextLengthMismatch`].
    pub fn update(
        &mut self,
        plaintext: &[u8],
    ) -> Result<Bytes, PlaintextLengthMismatch> {
        let consumed = self.consumed + plaintext.len() as u64;
        if consumed > self.plaintext_len {
            return Err(PlaintextLengthMismatch {
                expected: self.plaintext_len,
                actual: consumed,
            });
        }
        self.consumed = consumed;
        Ok(self.next_blocks(Input::Plaintext(plaintext)))
    }

    /// Encrypts the next `max` bytes of the zero padding, or what is left of
    /// it ([`padding_left`](Self::padding_left)), once the whole plaintext is
    /// in, and returns the ciphertext ready, as [`update`](Self::update)
    /// does. Called until no padding is left, it leaves
    /// [`finish`](Self::finish) only the last block and the MAC, as
    /// Signal-Desktop streams its padding in 64 KiB pieces
    /// (`appendPaddingStream`). Less plaintext than the encryptor was made
    /// for is a [`PlaintextLengthMismatch`].
    pub fn pad(
        &mut self,
        max: usize,
    ) -> Result<Bytes, PlaintextLengthMismatch> {
        self.whole_plaintext()?;
        let zeros =
            usize::try_from(self.padding).map_or(max, |left| left.min(max));
        self.padding -= zeros as u64;
        Ok(self.next_blocks(Input::Padding(zeros)))
    }

    /// Ends the ciphertext: the rest of the padded plaintext, PKCS#7's block
    /// and the MAC, with the attachment's digest. Less plaintext than the
    /// encryptor was made for is a [`PlaintextLengthMismatch`].
    pub fn finish(
        mut self,
    ) -> Result<(Bytes, AttachmentDigest), PlaintextLengthMismatch> {
        self.whole_plaintext()?;
        let padding = usize::try_from(self.padding)
            .expect("an attachment's padding fits in memory");
        let prefix = self.prefix();
        let body = self.partial_len + padding;
        let pkcs7 = BLOCK_LEN - body % BLOCK_LEN;
        let mut out = BytesMut::with_capacity(prefix + body + pkcs7 + MAC_LEN);
        out.extend_from_slice(&self.chain[..prefix]);
        out.extend_from_slice(&self.partial[..self.partial_len]);
        out.resize(prefix + body, 0);
        out.resize(prefix + body + pkcs7, pkcs7 as u8);
        self.encrypt(&mut out[prefix..]);
        self.absorb(&out);
        let mac = self.mac.finalize().into_bytes();
        out.extend_from_slice(&mac);
        self.digest.update(mac);
        let incremental_mac = self.chunk_macs.map(|mut chunk_macs| {
            chunk_macs.update(&mac);
            chunk_macs.finish()
        });
        let digest = AttachmentDigest {
            digest: self.digest.finalize().into(),
            incremental_mac,
        };
        Ok((out.freeze(), digest))
    }

    /// The plaintext taken so far.
    pub(crate) fn consumed(&self) -> u64 {
        self.consumed
    }

    /// The ciphertext given out so far.
    pub(crate) fn emitted(&self) -> u64 {
        self.emitted
    }

    /// A [`PlaintextLengthMismatch`] unless the whole plaintext is in.
    fn whole_plaintext(&self) -> Result<(), PlaintextLengthMismatch> {
        if self.consumed != self.plaintext_len {
            return Err(PlaintextLengthMismatch {
                expected: self.plaintext_len,
                actual: self.consumed,
            });
        }
        Ok(())
    }

    /// How much of the IV goes before the next ciphertext.
    fn prefix(&self) -> usize {
        if self.emitted == 0 {
            IV_LEN
        } else {
            0
        }
    }

    /// Encrypts the whole blocks `input` completes, after the IV the first
    /// time, and keeps the rest of it for the next.
    fn next_blocks(&mut self, input: Input<'_>) -> Bytes {
        let len = match input {
            Input::Plaintext(plaintext) => plaintext.len(),
            Input::Padding(zeros) => zeros,
        };
        let prefix = self.prefix();
        let buffered = self.partial_len + len;
        let blocks = buffered - buffered % BLOCK_LEN;
        let mut out = BytesMut::with_capacity(prefix + blocks);
        out.extend_from_slice(&self.chain[..prefix]);
        // The input's bytes that complete the blocks; the rest waits.
        let now = blocks.saturating_sub(self.partial_len);
        if blocks > 0 {
            out.extend_from_slice(&self.partial[..self.partial_len]);
            self.partial_len = 0;
        }
        let rest = &mut self.partial[self.partial_len..][..len - now];
        match input {
            Input::Plaintext(plaintext) => {
                out.extend_from_slice(&plaintext[..now]);
                rest.copy_from_slice(&plaintext[now..]);
            },
            Input::Padding(_) => {
                out.resize(prefix + blocks, 0);
                rest.fill(0);
            },
        }
        self.partial_len += len - now;
        self.encrypt(&mut out[prefix..]);
        self.absorb(&out);
        out.freeze()
    }

    fn encrypt(&mut self, blocks: &mut [u8]) {
        let (blocks, _) = CbcBlock::slice_as_chunks_mut(blocks);
        if blocks.is_empty() {
            return;
        }
        // Over the key schedule, borrowed: a mode can't be kept in the
        // encryptor, which snapshots clone, and cbc's modes aren't `Clone`.
        let mut cbc =
            cbc::Encryptor::<&Aes256Enc>::inner_iv_init(&self.aes, &self.chain);
        cbc.encrypt_blocks(blocks);
        self.chain = cbc.iv_state();
    }

    /// Takes the ciphertext given out, but the MAC, into the MAC, the digest
    /// and the incremental MAC.
    fn absorb(&mut self, ciphertext: &[u8]) {
        self.mac.update(ciphertext);
        self.digest.update(ciphertext);
        if let Some(chunk_macs) = &mut self.chunk_macs {
            chunk_macs.update(ciphertext);
        }
        self.emitted += ciphertext.len() as u64;
    }
}

impl fmt::Debug for AttachmentEncryptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentEncryptor")
            .field("plaintext_len", &self.plaintext_len)
            .field("consumed", &self.consumed)
            .field("emitted", &self.emitted)
            .field("incremental_mac", &self.chunk_macs.is_some())
            .finish_non_exhaustive()
    }
}

/// Decrypts an attachment a chunk at a time and checks it as Signal's clients
/// do: the incremental MAC's chunks as they arrive, if it has one, then the
/// MAC, the [`IntegrityCheck`], the padding and the length at the end.
///
/// With an incremental MAC, every byte it gives out verified first; without
/// one, the plaintext is unchecked until [`finish`](Self::finish) succeeds.
/// It gives out the plaintext up to the pointer's size, without the padding,
/// and takes no more ciphertext than that size allows
/// ([`ciphertext_limit`](Self::ciphertext_limit)).
pub struct AttachmentDecryptor {
    aes: Aes256Dec,
    /// Once the IV is in.
    cbc: Option<cbc::Decryptor<Aes256Dec>>,
    mac: HmacSha256,
    integrity: Integrity,
    chunk_check: Option<ChunkCheck>,
    /// The ciphertext the incremental MAC verified.
    verified: u64,
    /// The ciphertext from `pending_start` on, not decrypted yet.
    pending: BytesMut,
    pending_start: u64,
    received: u64,
    /// The most ciphertext `size` allows.
    limit: u64,
    /// The ciphertext in the MAC so far: all but what may be the MAC.
    mac_fed: u64,
    size: u64,
    /// The plaintext decrypted so far, padding included.
    decrypted: u64,
}

enum Integrity {
    EncryptedDigest(Sha256, [u8; 32]),
    PlaintextHash(Sha256, [u8; 32]),
}

struct ChunkCheck {
    validating: Validating<HmacSha256>,
    chunk_size: u64,
    /// The ciphertext checked so far.
    fed: u64,
}

impl ChunkCheck {
    /// Checks `ciphertext` up to each chunk's end at a time, so a failure
    /// names its chunk; returns how much is verified, `verified` before, of
    /// the ciphertext of a plaintext of `size` bytes.
    fn update(
        &mut self,
        mut ciphertext: &[u8],
        mut verified: u64,
        size: u64,
    ) -> Result<u64, AttachmentDecryptError> {
        while !ciphertext.is_empty() {
            let to_chunk_end = self.chunk_size - self.fed % self.chunk_size;
            let (piece, rest) = ciphertext.split_at(
                usize::try_from(to_chunk_end)
                    .map_or(ciphertext.len(), |end| end.min(ciphertext.len())),
            );
            let checked = self.validating.update(piece).map_err(|_| {
                AttachmentDecryptError::ChunkMacError {
                    offset: verified_plaintext(verified, size),
                }
            })?;
            verified += checked as u64;
            self.fed += piece.len() as u64;
            ciphertext = rest;
        }
        Ok(verified)
    }
}

/// How much of a plaintext of `size` bytes the first `verified` bytes of its
/// ciphertext decide: a plaintext block takes its ciphertext block and the
/// one before (the IV, for the first), so the plaintext of the whole blocks
/// before `verified` but the IV's, up to `size`.
fn verified_plaintext(verified: u64, size: u64) -> u64 {
    (verified - verified % BLOCK_LEN as u64)
        .saturating_sub(IV_LEN as u64)
        .min(size)
}

impl AttachmentDecryptor {
    /// Decrypts an attachment under `key` whose plaintext is `size` bytes
    /// (`AttachmentPointer.size`), checked against `integrity` and its
    /// incremental MAC if given one. An incremental MAC without a chunk size,
    /// or not made of whole MACs, is an [`InvalidIncrementalMac`].
    pub fn new(
        key: &[u8; 64],
        size: u64,
        integrity: IntegrityCheck,
        incremental_mac: Option<&IncrementalMac>,
    ) -> Result<Self, InvalidIncrementalMac> {
        let key: &Array<u8, U64> = key.into();
        let (aes_key, mac_key) = key.split_ref::<U32>();
        let mac = HmacSha256::new_from_slice(mac_key)
            .expect("HMAC takes a key of any length");
        let chunk_check = incremental_mac
            .map(|incremental| {
                let (macs, rest) = incremental.mac.as_chunks::<32>();
                if incremental.chunk_size == 0
                    || macs.is_empty()
                    || !rest.is_empty()
                {
                    return Err(InvalidIncrementalMac);
                }
                Ok(ChunkCheck {
                    validating: Incremental::new(
                        mac.clone(),
                        incremental.chunk_size as usize,
                    )
                    .validating(macs.iter()),
                    chunk_size: incremental.chunk_size.into(),
                    fed: 0,
                })
            })
            .transpose()?;
        let integrity = match integrity {
            IntegrityCheck::EncryptedDigest(digest) => {
                Integrity::EncryptedDigest(Sha256::new(), digest)
            },
            IntegrityCheck::PlaintextHash(hash) => {
                Integrity::PlaintextHash(Sha256::new(), hash)
            },
        };
        let limit = ciphertext_len(size);
        Ok(Self {
            aes: Aes256Dec::new(aes_key),
            cbc: None,
            mac,
            integrity,
            chunk_check,
            verified: 0,
            pending: BytesMut::new(),
            pending_start: 0,
            received: 0,
            limit: limit.saturating_add(limit / 20),
            mac_fed: 0,
            size,
            decrypted: 0,
        })
    }

    /// The most ciphertext the attachment's size allows: [`ciphertext_len`]
    /// of it and 5 % more, as Signal-Desktop bounds a download (`checkSize`),
    /// a margin for a sender whose padding came out a bucket up.
    pub fn ciphertext_limit(&self) -> u64 {
        self.limit
    }

    /// Takes the next ciphertext and returns the plaintext ready. What may be
    /// the last block and the MAC wait for [`finish`](Self::finish), and with
    /// an incremental MAC so does what it hasn't verified. Ciphertext past
    /// the [`ciphertext_limit`](Self::ciphertext_limit) is
    /// [`AttachmentDecryptError::CiphertextTooLong`], a chunk that doesn't
    /// verify [`AttachmentDecryptError::ChunkMacError`]. An error ends the
    /// decryption.
    pub fn update(
        &mut self,
        ciphertext: &[u8],
    ) -> Result<Bytes, AttachmentDecryptError> {
        let received = self.received + ciphertext.len() as u64;
        if received > self.limit {
            return Err(AttachmentDecryptError::CiphertextTooLong {
                limit: self.limit,
                length: received,
            });
        }
        if let Some(chunk_check) = &mut self.chunk_check {
            self.verified =
                chunk_check.update(ciphertext, self.verified, self.size)?;
        }
        if let Integrity::EncryptedDigest(digest, _) = &mut self.integrity {
            digest.update(ciphertext);
        }
        self.pending.extend_from_slice(ciphertext);
        self.received = received;
        let mac_end = self.received.saturating_sub(MAC_LEN as u64);
        if mac_end > self.mac_fed {
            let from = (self.mac_fed - self.pending_start) as usize;
            let to = (mac_end - self.pending_start) as usize;
            self.mac.update(&self.pending[from..to]);
            self.mac_fed = mac_end;
        }
        let mut ready =
            self.received.saturating_sub((BLOCK_LEN + MAC_LEN) as u64);
        if self.chunk_check.is_some() {
            ready = ready.min(self.verified);
        }
        let plaintext = self.decrypt_to(ready);
        Ok(self.trim(plaintext))
    }

    /// Ends the ciphertext: checks the incremental MAC's last chunk, the MAC
    /// and the digest, then returns the rest of the plaintext and checks its
    /// padding, its length (a plaintext shorter than `size` is
    /// [`AttachmentDecryptError::PlaintextTooShort`]) and its hash.
    pub fn finish(mut self) -> Result<Bytes, AttachmentDecryptError> {
        if let Some(chunk_check) = self.chunk_check.take() {
            chunk_check.validating.finalize().map_err(|_| {
                AttachmentDecryptError::ChunkMacError {
                    offset: verified_plaintext(self.verified, self.size),
                }
            })?;
        }
        if self.received < (IV_LEN + BLOCK_LEN + MAC_LEN) as u64 {
            return Err(AttachmentDecryptError::MacError);
        }
        let their_mac = self.pending.split_off(self.pending.len() - MAC_LEN);
        self.mac
            .clone()
            .verify_slice(&their_mac)
            .map_err(|_| AttachmentDecryptError::MacError)?;
        if let Integrity::EncryptedDigest(digest, expected) = &self.integrity {
            if digest.clone().finalize()[..] != expected[..] {
                return Err(AttachmentDecryptError::DigestMismatch);
            }
        }
        let mut plaintext = self.decrypt_to(self.received - MAC_LEN as u64);
        if !self.pending.is_empty() || plaintext.is_empty() {
            return Err(AttachmentDecryptError::PaddingError);
        }
        let last = plaintext.len() - BLOCK_LEN;
        let kept = Pkcs7::raw_unpad(&plaintext[last..])
            .map_err(|_| AttachmentDecryptError::PaddingError)?
            .len();
        plaintext.truncate(last + kept);
        let total = self.decrypted + plaintext.len() as u64;
        if total < self.size {
            return Err(AttachmentDecryptError::PlaintextTooShort {
                size: self.size,
                plaintext: total,
            });
        }
        let plaintext = self.trim(plaintext);
        if let Integrity::PlaintextHash(hash, expected) = &self.integrity {
            if hash.clone().finalize()[..] != expected[..] {
                return Err(AttachmentDecryptError::PlaintextHashMismatch);
            }
        }
        Ok(plaintext)
    }

    /// Decrypts the whole blocks of the ciphertext before `end`.
    fn decrypt_to(&mut self, end: u64) -> BytesMut {
        if self.cbc.is_none() {
            if end < IV_LEN as u64 {
                return BytesMut::new();
            }
            let mut iv = CbcBlock::default();
            iv.copy_from_slice(&self.pending[..IV_LEN]);
            self.pending.advance(IV_LEN);
            self.pending_start = IV_LEN as u64;
            self.cbc =
                Some(cbc::Decryptor::inner_iv_init(self.aes.clone(), &iv));
        }
        let blocks = end.saturating_sub(self.pending_start) / BLOCK_LEN as u64;
        let mut plaintext =
            self.pending.split_to((blocks * BLOCK_LEN as u64) as usize);
        self.pending_start += plaintext.len() as u64;
        if let Some(cbc) = &mut self.cbc {
            cbc.decrypt_blocks(CbcBlock::slice_as_chunks_mut(&mut plaintext).0);
        }
        plaintext
    }

    /// The plaintext up to the attachment's size, which leaves out the
    /// padding; hashed if checked against a plaintext hash.
    fn trim(&mut self, mut plaintext: BytesMut) -> Bytes {
        let start = self.decrypted;
        self.decrypted += plaintext.len() as u64;
        let kept = self.size.saturating_sub(start).min(plaintext.len() as u64);
        plaintext.truncate(kept as usize);
        if let Integrity::PlaintextHash(hash, _) = &mut self.integrity {
            hash.update(&plaintext);
        }
        plaintext.freeze()
    }
}

impl fmt::Debug for AttachmentDecryptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentDecryptor")
            .field("size", &self.size)
            .field("received", &self.received)
            .field("verified", &self.verified)
            .field("incremental_mac", &self.chunk_check.is_some())
            .finish_non_exhaustive()
    }
}

/// The plaintext an upload encrypts. An upload that goes on after an
/// interruption reads it again from where the CDN's copy needs it.
pub trait PlaintextSource {
    type Error: std::error::Error + 'static;

    /// The plaintext from byte `offset` to its end.
    fn read_from(
        &mut self,
        offset: u64,
    ) -> LocalBoxStream<'_, Result<Bytes, Self::Error>>;
}

/// An attachment in memory, read in 64 KiB pieces without a copy.
impl PlaintextSource for Bytes {
    type Error = Infallible;

    fn read_from(
        &mut self,
        offset: u64,
    ) -> LocalBoxStream<'_, Result<Bytes, Infallible>> {
        let start = usize::try_from(offset)
            .map_or(self.len(), |offset| offset.min(self.len()));
        let rest = self.slice(start..);
        stream::iter(
            (0..rest.len())
                .step_by(PIECE)
                .map(move |at| Ok(rest.slice(at..rest.len().min(at + PIECE)))),
        )
        .boxed_local()
    }
}

/// Why [`upload_stream`] stopped.
#[derive(thiserror::Error, Debug)]
pub enum UploadStreamError<E> {
    /// The plaintext couldn't be read.
    #[error("the attachment's plaintext could not be read")]
    Source(#[source] E),
    /// The plaintext isn't as long as the encryptor was made for.
    #[error(transparent)]
    PlaintextLength(#[from] PlaintextLengthMismatch),
    #[error(transparent)]
    Service(#[from] ServiceError),
}

/// Why [`download_stream`] or its stream ended early.
#[derive(thiserror::Error, Debug)]
pub enum DownloadStreamError {
    /// The attachment failed a check. With an incremental MAC every byte
    /// given out verified; without one, none did.
    #[error(transparent)]
    Decrypt(#[from] AttachmentDecryptError),
    #[error(transparent)]
    Service(#[from] ServiceError),
}

impl SignalWebSocket<Identified> {
    /// An upload form for an attachment of `upload_length` bytes of
    /// ciphertext ([`ciphertext_len`] of its plaintext's), which the CDN
    /// takes no more than: `GET /v4/attachments/form/upload?uploadLength=`
    /// (Signal-Server's `AttachmentControllerV4`). A length past the server's
    /// limit is [`ServiceError::AttachmentTooLarge`].
    pub async fn get_upload_form(
        &mut self,
        upload_length: u64,
    ) -> Result<AttachmentUploadForm, ServiceError> {
        self.http_request(
            Method::GET,
            format!("/v4/attachments/form/upload?uploadLength={upload_length}"),
        )?
        .send()
        .await?
        .service_error_for_status_with(get_attachment_upload_form_errors)
        .await?
        .json()
        .await
    }
}

/// A resumable upload of an attachment to the CDN its form names: Google
/// Cloud Storage's resumable upload on CDN2 (Signal-Desktop's
/// `putEncryptedAttachment`), TUS's creation with upload on CDN3 (its
/// `tusProtocol.node.ts`).
///
/// It keeps the encryptor and the upload's place, so [`upload_stream`] goes
/// on from what the CDN holds, in the same call after an interruption or in a
/// later one, from the same plaintext.
pub struct UploadSession {
    cdn: u32,
    key: String,
    location: Url,
    /// The form's headers but `host`.
    headers: HeaderMap,
    protocol: Protocol,
    start: AttachmentEncryptor,
    /// The encryptor as it was along the ciphertext, in order, `spacing`
    /// apart.
    snapshots: Vec<AttachmentEncryptor>,
    spacing: u64,
    /// How much of the ciphertext the CDN holds, while that is known.
    held: Option<u64>,
}

enum Protocol {
    /// CDN2's session, once the signed location started it.
    Gcs(Option<Url>),
    /// CDN3's upload, the signed location's with the key, and whether a
    /// creation went out.
    Tus { upload: Url, created: bool },
}

impl UploadSession {
    /// The upload of `plaintext_len` bytes of plaintext encrypted under `key`
    /// and `iv` ([`AttachmentEncryptor::new`]) with `form`, which was asked
    /// for the ciphertext's length ([`ciphertext_len`] of the plaintext's,
    /// [`SignalWebSocket::get_upload_form`]). The session makes the whole
    /// ciphertext, so it makes its encryptor.
    ///
    /// The CDN's requests carry the form's headers but `host`: a request goes
    /// to its URL's authority, so a form whose `host` names another is
    /// refused. A CDN other than 2 and 3 is
    /// [`ServiceError::UnknownCdnVersion`].
    pub fn new(
        form: AttachmentUploadForm,
        key: &[u8; 64],
        iv: [u8; 16],
        plaintext_len: u64,
        incremental_mac: WithIncrementalMac,
    ) -> Result<Self, ServiceError> {
        let AttachmentUploadForm {
            cdn,
            key: cdn_key,
            headers: form_headers,
            signed_upload_location: location,
        } = form;
        let mut headers = HeaderMap::with_capacity(form_headers.len());
        for (name, value) in form_headers {
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(http::Error::from)?;
            let value =
                HeaderValue::from_str(&value).map_err(http::Error::from)?;
            if name == HOST {
                if !value
                    .as_bytes()
                    .eq_ignore_ascii_case(authority(&location).as_bytes())
                {
                    return Err(ServiceError::InvalidFrame {
                        reason: "an upload form's host isn't its location's",
                    });
                }
                continue;
            }
            headers.append(name, value);
        }
        let protocol = match cdn {
            2 => Protocol::Gcs(None),
            3 => {
                // Signal-Desktop's, in place of the form's.
                let metadata =
                    format!("filename {}", BASE64_STANDARD.encode(&cdn_key));
                headers.insert(
                    UPLOAD_METADATA,
                    HeaderValue::from_str(&metadata)
                        .map_err(http::Error::from)?,
                );
                let mut upload = location.clone();
                upload
                    .path_segments_mut()
                    .map_err(|()| ServiceError::InvalidFrame {
                        reason: "an upload location without a path",
                    })?
                    .pop_if_empty()
                    .push(&cdn_key);
                Protocol::Tus {
                    upload,
                    created: false,
                }
            },
            cdn => return Err(ServiceError::UnknownCdnVersion(cdn)),
        };
        let start =
            AttachmentEncryptor::new(key, iv, plaintext_len, incremental_mac);
        let spacing =
            SNAPSHOT_SPACING.max(start.ciphertext_len().div_ceil(SNAPSHOTS));
        Ok(Self {
            cdn,
            key: cdn_key,
            location,
            headers,
            protocol,
            start,
            snapshots: Vec::new(),
            spacing,
            held: Some(0),
        })
    }

    /// `AttachmentPointer.cdnNumber`.
    pub fn cdn(&self) -> u32 {
        self.cdn
    }

    /// `AttachmentPointer.cdnKey`.
    pub fn cdn_key(&self) -> &str {
        &self.key
    }

    /// The ciphertext's length.
    pub fn upload_length(&self) -> u64 {
        self.start.ciphertext_len()
    }

    /// Whether the upload goes on after `error` from its CDN: a connection
    /// that broke or never came, or on CDN2 a status Google Cloud Storage's
    /// resumable uploads go on after ([`gcs_transient`]).
    fn resumes_after(&self, error: &ServiceError) -> bool {
        interrupted(error)
            || (matches!(self.protocol, Protocol::Gcs(_))
                && gcs_transient(error))
    }

    /// How much of the ciphertext the CDN holds: a CDN2 session's status, a
    /// CDN3 upload's `HEAD`; none before a session or a creation. A CDN3
    /// upload the CDN doesn't have is created again.
    async fn probe(
        &mut self,
        service: &PushService,
    ) -> Result<u64, ServiceError> {
        let length = self.upload_length();
        match &mut self.protocol {
            Protocol::Gcs(None) | Protocol::Tus { created: false, .. } => Ok(0),
            Protocol::Gcs(Some(session)) => {
                let response = cdn_request(service, Method::PUT, session, 2)?
                    .header(CONTENT_RANGE, format!("bytes */{length}"))
                    .send()
                    .await?;
                match response.status {
                    StatusCode::OK | StatusCode::CREATED => Ok(length),
                    StatusCode::PERMANENT_REDIRECT => {
                        gcs_held(&response.headers, length)
                    },
                    _ => Err(response.status_error().await),
                }
            },
            Protocol::Tus { upload, created } => {
                let response =
                    tus_request(service, Method::HEAD, upload, &self.headers)?
                        .send()
                        .await?;
                match response.status {
                    status if status.is_success() => {
                        tus_offset(&response.headers, length)
                    },
                    StatusCode::NOT_FOUND | StatusCode::GONE => {
                        *created = false;
                        Ok(0)
                    },
                    _ => Err(response.status_error().await),
                }
            },
        }
    }

    /// Sends the ciphertext from `held`, which the CDN holds, to its end.
    async fn attempt<S: PlaintextSource>(
        &mut self,
        service: &PushService,
        held: u64,
        source: &mut S,
        progress: &mut dyn FnMut(u64),
    ) -> Result<Attempt, UploadStreamError<S::Error>> {
        let length = self.upload_length();
        let Self {
            location,
            headers,
            protocol,
            start,
            snapshots,
            spacing,
            held: known,
            ..
        } = self;
        // The CDN's copy may move from here on.
        *known = None;
        let (request, gcs) = match protocol {
            Protocol::Gcs(session) => {
                let session = match session {
                    Some(session) => session,
                    None => match start_gcs(service, location, headers).await {
                        Ok(url) => session.insert(url),
                        Err(error)
                            if interrupted(&error) || gcs_transient(&error) =>
                        {
                            return Ok(Attempt::Interrupted(error));
                        },
                        Err(error) => return Err(error.into()),
                    },
                };
                let request = cdn_request(service, Method::PUT, session, 2)?
                    .header(
                        CONTENT_RANGE,
                        format!("bytes {held}-{}/{length}", length - 1),
                    );
                (request, true)
            },
            Protocol::Tus { upload, created } => {
                let request = if *created {
                    tus_request(service, Method::PATCH, upload, headers)?
                        .header(UPLOAD_OFFSET, held)
                } else {
                    *created = true;
                    tus_request(service, Method::POST, location, headers)?
                        .header(UPLOAD_LENGTH, length)
                };
                let request = request
                    .header(CONTENT_TYPE, "application/offset+octet-stream");
                (request, false)
            },
        };
        let (sink, body) = mpsc::channel::<Bytes>(0);
        let request = request
            .body(HttpBody::Stream {
                len: length - held,
                stream: body.map(Ok::<_, io::Error>).boxed(),
            })
            .send();
        let encryption = Encryption {
            start,
            snapshots,
            spacing: *spacing,
        };
        let mut pump =
            pin!(pump(encryption, held, source, Some(sink), progress));
        let mut request = pin!(request);
        let mut pumped = None;
        // The pump fills the body as the transport takes it; a source's or
        // the encryptor's failure drops the request.
        let answer = poll_fn(|cx| {
            if pumped.is_none() {
                if let Poll::Ready(pumping) = pump.as_mut().poll(cx) {
                    match pumping {
                        Ok(handed_over) => pumped = Some(handed_over),
                        Err(error) => return Poll::Ready(Err(error)),
                    }
                }
            }
            request.as_mut().poll(cx).map(Ok)
        })
        .await?;
        let response = match answer {
            Ok(response) => response,
            Err(error) if interrupted(&error) => {
                return Ok(Attempt::Interrupted(error));
            },
            Err(error) => return Err(error.into()),
        };
        match answer_to_body(gcs, response, length).await? {
            BodyAnswer::Partial(error) => Ok(Attempt::Interrupted(error)),
            BodyAnswer::Complete => {
                let handed_over = match pumped {
                    Some(handed_over) => handed_over,
                    None => match pump.as_mut().now_or_never() {
                        Some(pumping) => pumping?,
                        None => None,
                    },
                };
                let digest = handed_over.ok_or(ServiceError::InvalidFrame {
                    reason: "a CDN completed an upload it wasn't sent",
                })?;
                *known = Some(length);
                Ok(Attempt::Complete(digest))
            },
        }
    }
}

impl fmt::Debug for UploadSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadSession")
            .field("cdn", &self.cdn)
            .field("key", &self.key)
            .field("upload_length", &self.upload_length())
            .field("held", &self.held)
            .finish_non_exhaustive()
    }
}

enum Attempt {
    Complete(AttachmentDigest),
    /// The CDN may hold part of it: ask it how much, and go on.
    Interrupted(ServiceError),
}

enum BodyAnswer {
    Complete,
    /// It may hold part, which `ServiceError` says if the upload stops here.
    Partial(ServiceError),
}

/// What a CDN's answer to an upload's body says. On CDN2 a 308 says GCS
/// holds part of it, and so may a request that timed out or a server's
/// failure ([`gcs_transient`]): the session's status tells how much.
async fn answer_to_body(
    gcs: bool,
    response: HttpResponse,
    length: u64,
) -> Result<BodyAnswer, ServiceError> {
    if gcs {
        if matches!(response.status, StatusCode::OK | StatusCode::CREATED) {
            return Ok(BodyAnswer::Complete);
        }
        let partial = response.status == StatusCode::PERMANENT_REDIRECT;
        let error = response.status_error().await;
        if partial || gcs_transient(&error) {
            return Ok(BodyAnswer::Partial(error));
        }
        return Err(error);
    }
    if !response.status.is_success() {
        return Err(response.status_error().await);
    }
    // TUS answers with the upload's new offset.
    if response.headers.contains_key(UPLOAD_OFFSET)
        && tus_offset(&response.headers, length)? < length
    {
        return Ok(BodyAnswer::Partial(ServiceError::InvalidFrame {
            reason: "a CDN3 upload ended short of its length",
        }));
    }
    Ok(BodyAnswer::Complete)
}

/// Encrypts the plaintext from `source` into `session`'s upload; returns the
/// attachment's digest once the CDN holds all of it.
///
/// The plaintext is read and encrypted as the transport takes the body, so
/// nothing holds the whole attachment. After an interruption (the transport's
/// `Connect`, `Timeout` or `Closed`, a CDN that took part of a body, or on
/// CDN2 a 408 or 5xx, which Google Cloud Storage's resumable uploads go on
/// after) it asks the CDN at once how much it holds and goes on from there:
/// the encryptor from a copy kept no further than that, the plaintext read
/// again from the copy's offset, and what the CDN holds digested but not sent
/// again. A CDN that holds everything gets no body, and the digest comes
/// back.
///
/// An interruption counts against the upload only once the CDN's answer shows
/// that it moved the upload no further; a question the CDN doesn't answer
/// counts apart. Before going on after the first, second and third of either
/// in a row it waits 1, 2 and 3 s on `clock`; the fourth ends the upload with
/// its error, and the session can go on in a later call. Any other failure
/// ends it at once: a status (a 429 with its wait), a source's error, or a
/// plaintext of another length than the encryptor's.
///
/// `progress` hears, in each call, where the upload starts (how much of the
/// ciphertext the CDN holds) and then how much the transport has taken or the
/// CDN holds, each time that grows.
pub async fn upload_stream<S: PlaintextSource>(
    service: &PushService,
    clock: &dyn Clock,
    session: &mut UploadSession,
    source: &mut S,
    mut progress: impl FnMut(u64),
) -> Result<AttachmentDigest, UploadStreamError<S::Error>> {
    let mut reported: Option<u64> = None;
    let mut report = |at: u64| {
        if reported.is_none_or(|reported| at > reported) {
            reported = Some(at);
            progress(at);
        }
    };
    let length = session.upload_length();
    // Attempts in a row the CDN shows moved nothing, and questions in a row
    // it left unanswered.
    let (mut stalled, mut unanswered) = (0, 0);
    // Where the last attempt started and what stopped it, until the CDN's
    // answer tells whether it moved the upload.
    let mut broken: Option<(u64, ServiceError)> = None;
    loop {
        let held = match session.held {
            Some(held) => held,
            None => match session.probe(service).await {
                Ok(held) => {
                    unanswered = 0;
                    held
                },
                Err(error) if session.resumes_after(&error) => {
                    tracing::debug!(
                        error = &error as &dyn std::error::Error,
                        "attachment upload's status unanswered"
                    );
                    clock.sleep(stall(&mut unanswered, error)?).await;
                    continue;
                },
                Err(error) => return Err(error.into()),
            },
        };
        session.held = Some(held);
        report(held);
        if let Some((from, error)) = broken.take() {
            if held > from {
                stalled = 0;
            } else {
                clock.sleep(stall(&mut stalled, error)?).await;
            }
        }
        if held == length {
            let encryption = Encryption {
                start: &session.start,
                snapshots: &mut session.snapshots,
                spacing: session.spacing,
            };
            let digest =
                pump(encryption, length, source, None, &mut |_| {}).await?;
            return Ok(digest.expect("a pump without a sink hands all over"));
        }
        match session.attempt(service, held, source, &mut report).await? {
            Attempt::Complete(digest) => {
                report(length);
                return Ok(digest);
            },
            Attempt::Interrupted(error) => {
                tracing::debug!(
                    error = &error as &dyn std::error::Error,
                    held,
                    "attachment upload interrupted"
                );
                broken = Some((held, error));
            },
        }
    }
}

/// Counts one more interruption in a row that moved a transfer no further:
/// how long to wait before going on ([`RESUME_DELAYS`]), or its error once
/// there were too many.
fn stall(
    stalled: &mut usize,
    error: ServiceError,
) -> Result<Duration, ServiceError> {
    *stalled += 1;
    RESUME_DELAYS.get(*stalled - 1).copied().ok_or(error)
}

/// An upload's encryptor: as it started, and as it was along the way.
struct Encryption<'a> {
    start: &'a AttachmentEncryptor,
    snapshots: &'a mut Vec<AttachmentEncryptor>,
    spacing: u64,
}

/// Encrypts the plaintext from the last state of the encryptor no further
/// than `from` and hands the ciphertext from `from` on to `sink`, keeping a
/// snapshot each time the encryptor passes a multiple of the spacing for the
/// first time. The padding goes in pieces no longer than an attachment in
/// memory's ([`PIECE`]), so a snapshot can fall inside it too. Returns the
/// digest, or `None` once the sink's receiver is gone. Snapshots are of one
/// deterministic encryption, so any of them goes on to the same ciphertext.
async fn pump<S: PlaintextSource>(
    encryption: Encryption<'_>,
    from: u64,
    source: &mut S,
    mut sink: Option<mpsc::Sender<Bytes>>,
    report: &mut dyn FnMut(u64),
) -> Result<Option<AttachmentDigest>, UploadStreamError<S::Error>> {
    let Encryption {
        start,
        snapshots,
        spacing,
    } = encryption;
    let mut encryptor = snapshots
        .iter()
        .rev()
        .find(|snapshot| snapshot.emitted() <= from)
        .unwrap_or(start)
        .clone();
    let mut mark = snapshots
        .last()
        .map_or(spacing, |last| (last.emitted() / spacing + 1) * spacing);
    let mut keep = |encryptor: &AttachmentEncryptor| {
        if encryptor.emitted() >= mark {
            snapshots.push(encryptor.clone());
            mark = (encryptor.emitted() / spacing + 1) * spacing;
        }
    };
    let mut plaintext = source.read_from(encryptor.consumed());
    while let Some(chunk) = plaintext
        .try_next()
        .await
        .map_err(UploadStreamError::Source)?
    {
        keep(&encryptor);
        let at = encryptor.emitted();
        let ciphertext = encryptor.update(&chunk)?;
        if !hand_over(&mut sink, at, ciphertext, from, report).await {
            return Ok(None);
        }
    }
    while encryptor.padding_left() > 0 {
        keep(&encryptor);
        let at = encryptor.emitted();
        let ciphertext = encryptor.pad(PIECE)?;
        if !hand_over(&mut sink, at, ciphertext, from, report).await {
            return Ok(None);
        }
    }
    let at = encryptor.emitted();
    let (tail, digest) = encryptor.finish()?;
    if !hand_over(&mut sink, at, tail, from, report).await {
        return Ok(None);
    }
    Ok(Some(digest))
}

/// Hands `ciphertext`, which starts at `at`, from `from` on to `sink`;
/// `false` once its receiver is gone.
async fn hand_over(
    sink: &mut Option<mpsc::Sender<Bytes>>,
    at: u64,
    ciphertext: Bytes,
    from: u64,
    report: &mut dyn FnMut(u64),
) -> bool {
    let end = at + ciphertext.len() as u64;
    let Some(sink) = sink else { return true };
    if end <= from {
        return true;
    }
    // Less than `ciphertext`'s length.
    let skipped = from.saturating_sub(at) as usize;
    if sink.send(ciphertext.slice(skipped..)).await.is_err() {
        return false;
    }
    report(end);
    true
}

/// Starts a CDN2 resumable upload at the form's signed location; returns
/// the session's URL.
async fn start_gcs(
    service: &PushService,
    location: &Url,
    headers: &HeaderMap,
) -> Result<Url, ServiceError> {
    let mut request = cdn_request(service, Method::POST, location, 2)?;
    for (name, value) in headers {
        request = request.header(name, value);
    }
    let response = request
        .header(CONTENT_TYPE, "application/octet-stream")
        .send()
        .await?
        .error_for_status()
        .await?;
    let session = response
        .headers
        .get(LOCATION)
        .ok_or(ServiceError::InvalidFrame {
            reason: "missing location header in HTTP response",
        })?
        .to_str()
        .map_err(|_| ServiceError::InvalidFrame {
            reason: "invalid location header bytes in HTTP response",
        })?;
    Ok(location.join(session)?)
}

fn cdn_request<'a>(
    service: &'a PushService,
    method: Method,
    url: &Url,
    cdn: u32,
) -> Result<RequestBuilder<'a>, ServiceError> {
    service.request(
        method,
        Endpoint::absolute(url.clone(), EndpointKind::Cdn(cdn)),
        HttpAuthOverride::Unidentified,
    )
}

fn tus_request<'a>(
    service: &'a PushService,
    method: Method,
    url: &Url,
    headers: &HeaderMap,
) -> Result<RequestBuilder<'a>, ServiceError> {
    let mut request = cdn_request(service, method, url, 3)?;
    for (name, value) in headers {
        request = request.header(name, value);
    }
    Ok(request.header(TUS_RESUMABLE, "1.0.0"))
}

/// What a CDN2 308 says the session holds: its `Range`, `bytes=0-<last>`,
/// short of the whole, or nothing without one.
fn gcs_held(headers: &HeaderMap, length: u64) -> Result<u64, ServiceError> {
    let Some(range) = headers.get(RANGE) else {
        return Ok(0);
    };
    range
        .to_str()
        .ok()
        .and_then(|range| range.strip_prefix("bytes=0-"))
        .and_then(decimal)
        .and_then(|last| last.checked_add(1))
        .filter(|&held| held < length)
        .ok_or(ServiceError::InvalidFrame {
            reason: "invalid Range in a CDN2 upload's status",
        })
}

/// A CDN3 upload's `Upload-Offset`, at most its length.
fn tus_offset(headers: &HeaderMap, length: u64) -> Result<u64, ServiceError> {
    headers
        .get(UPLOAD_OFFSET)
        .and_then(|offset| offset.to_str().ok())
        .and_then(decimal)
        .filter(|&offset| offset <= length)
        .ok_or(ServiceError::InvalidFrame {
            reason: "invalid Upload-Offset in a CDN3 answer",
        })
}

/// A URL's host and port, as a `host` header names them.
fn authority(url: &Url) -> String {
    let host = url.host_str().unwrap_or_default();
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    }
}

/// A connection that broke or never came: what a resumable transfer goes on
/// after.
fn interrupted(error: &ServiceError) -> bool {
    matches!(
        error,
        ServiceError::Transport(error)
            if matches!(
                error.kind(),
                TransportErrorKind::Connect
                    | TransportErrorKind::Timeout
                    | TransportErrorKind::Closed
            )
    )
}

/// A CDN2 status a resumable upload goes on after: a request that timed out
/// (408) or a server's failure (5xx), which Google Cloud Storage's resumable
/// uploads are retried after (Signal-Desktop's `putEncryptedAttachment` asks
/// for the status after any failure of a body). A 429 ends the upload with
/// its wait.
fn gcs_transient(error: &ServiceError) -> bool {
    matches!(
        error,
        ServiceError::UnhandledResponseCode { status, .. }
            if *status == StatusCode::REQUEST_TIMEOUT
                || status.is_server_error()
    )
}

/// Downloads the attachment `key` from CDN `cdn` and decrypts it as it
/// arrives (`GET /attachments/{key}`, as
/// [`PushService::get_attachment_range`] asks for it).
///
/// Returns once the CDN answered, with its refusal as the error (404 once it
/// no longer has the attachment); a first request whose connection broke or
/// never came is asked again as the stream's are (below), so the fourth in a
/// row is the error. An answer that says the attachment is
/// longer than `decryptor` takes ([`AttachmentDecryptor::ciphertext_limit`]:
/// a whole answer's `Content-Length`, a partial one's complete length) is
/// [`AttachmentDecryptError::CiphertextTooLong`] before its body, as
/// Signal-Android refuses a download's `Content-Length` past its bound.
///
/// The stream gives out the plaintext as `decryptor` does and ends after the
/// last of it, or with the error that stopped it, never early without one: a
/// body that runs past the bound stops there. A connection that broke, or a
/// partial answer that ended short of the object, is asked again with a
/// `Range` from the ciphertext it had: at once if its body moved the
/// download, else after waiting 1, 2 and 3 s on `clock` for the first,
/// second and third interruption in a row that moved it no further; the
/// fourth ends the stream. An incremental MAC's chunk covers every byte
/// before it, so a download always reads the ciphertext from its start.
pub async fn download_stream(
    service: &PushService,
    clock: Rc<dyn Clock>,
    cdn: u32,
    key: &str,
    decryptor: AttachmentDecryptor,
) -> Result<
    LocalBoxStream<'static, Result<Bytes, DownloadStreamError>>,
    DownloadStreamError,
> {
    let mut download = Download {
        service: service.clone(),
        clock,
        cdn,
        key: key.to_owned(),
        limit: decryptor.ciphertext_limit(),
        decryptor: Some(decryptor),
        body: stream::empty().boxed_local(),
        skip: 0,
        position: 0,
        total: None,
        whole: false,
        stalled: 0,
        asked_from: 0,
    };
    download.request().await?;
    Ok(stream::unfold(download, |mut download| async move {
        let item = download.next().await?;
        Some((item, download))
    })
    .boxed_local())
}

struct Download {
    service: PushService,
    clock: Rc<dyn Clock>,
    cdn: u32,
    key: String,
    /// The decryptor's [`AttachmentDecryptor::ciphertext_limit`].
    limit: u64,
    /// `None` once the download ended.
    decryptor: Option<AttachmentDecryptor>,
    body: LocalBoxStream<'static, Result<Bytes, TransportError>>,
    /// What the body starts with that the decryptor had.
    skip: u64,
    /// The ciphertext the decryptor had.
    position: u64,
    /// The ciphertext's length, once the CDN said it.
    total: Option<u64>,
    /// Whether the body is the whole object, which its clean end completes.
    whole: bool,
    /// Interruptions in a row that moved the download no further.
    stalled: usize,
    /// The ciphertext the decryptor had when the last request went out.
    asked_from: u64,
}

impl Download {
    /// Goes on with the CDN's answer, or refuses one that says the
    /// ciphertext is longer than the decryptor takes.
    fn take(
        &mut self,
        answer: RangedDownload,
    ) -> Result<(), AttachmentDecryptError> {
        let RangedDownload {
            start,
            whole,
            total_len,
            body,
        } = answer;
        if let Some(length) = total_len.filter(|&length| length > self.limit) {
            return Err(AttachmentDecryptError::CiphertextTooLong {
                limit: self.limit,
                length,
            });
        }
        self.skip = self.position - start;
        self.whole = whole;
        self.total = total_len.or(self.total);
        self.body = body;
        Ok(())
    }

    /// The next plaintext, the error that ends the download, or `None` after
    /// it ended.
    async fn next(&mut self) -> Option<Result<Bytes, DownloadStreamError>> {
        loop {
            self.decryptor.as_ref()?;
            match self.body.next().await {
                Some(Ok(mut chunk)) => {
                    let skipped = self.skip.min(chunk.len() as u64);
                    chunk.advance(skipped as usize);
                    self.skip -= skipped;
                    if chunk.is_empty() {
                        continue;
                    }
                    self.position += chunk.len() as u64;
                    match self.decryptor.as_mut()?.update(&chunk) {
                        Ok(plaintext) if plaintext.is_empty() => {},
                        Ok(plaintext) => return Some(Ok(plaintext)),
                        Err(error) => return self.fail(error.into()),
                    }
                },
                Some(Err(error)) => {
                    let error = ServiceError::from(error);
                    if !interrupted(&error) {
                        return self.fail(error.into());
                    }
                    if let Err(error) = self.resume(error).await {
                        return self.fail(error);
                    }
                },
                None if self.complete() => {
                    return match self.decryptor.take()?.finish() {
                        Ok(plaintext) if plaintext.is_empty() => None,
                        Ok(plaintext) => Some(Ok(plaintext)),
                        Err(error) => Some(Err(error.into())),
                    };
                },
                None => {
                    let early = ServiceError::Transport(
                        TransportErrorKind::Closed.into(),
                    );
                    if let Err(error) = self.resume(early).await {
                        return self.fail(error);
                    }
                },
            }
        }
    }

    fn fail(
        &mut self,
        error: DownloadStreamError,
    ) -> Option<Result<Bytes, DownloadStreamError>> {
        self.decryptor = None;
        Some(Err(error))
    }

    /// Whether the body's clean end is the ciphertext's.
    fn complete(&self) -> bool {
        self.total
            .map_or(self.whole, |total| self.position >= total)
    }

    /// Asks the CDN for the ciphertext from where the decryptor is and goes
    /// on with its answer; a request whose connection broke or never came is
    /// asked again after its [`pause`](Self::pause).
    async fn request(&mut self) -> Result<(), DownloadStreamError> {
        loop {
            self.asked_from = self.position;
            match self
                .service
                .get_attachment_range(self.cdn, &self.key, self.position)
                .await
            {
                Ok(answer) => {
                    self.take(answer)?;
                    return Ok(());
                },
                Err(error) if interrupted(&error) => self.pause(error).await?,
                Err(error) => return Err(error.into()),
            }
        }
    }

    /// Asks the CDN again after `error` stopped the body.
    async fn resume(
        &mut self,
        error: ServiceError,
    ) -> Result<(), DownloadStreamError> {
        self.pause(error).await?;
        self.request().await
    }

    /// Waits before the next request after `error`: not at all if the
    /// download moved since the last request, else the next of
    /// [`RESUME_DELAYS`] on the clock; `error` once there were too many.
    async fn pause(&mut self, error: ServiceError) -> Result<(), ServiceError> {
        tracing::debug!(
            error = &error as &dyn std::error::Error,
            position = self.position,
            "attachment download interrupted"
        );
        if self.position > self.asked_from {
            self.stalled = 0;
        } else {
            let wait = stall(&mut self.stalled, error)?;
            self.clock.sleep(wait).await;
        }
        Ok(())
    }
}
