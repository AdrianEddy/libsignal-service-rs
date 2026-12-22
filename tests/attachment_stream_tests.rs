//! Attachments a chunk at a time (SF12): the streaming encryptor and
//! decryptor against the in-place cipher and libsignal's incremental MAC,
//! uploads to an in-memory CDN2 (GCS's resumable uploads) and CDN3 (TUS)
//! that go on after a dropped connection, and downloads that decrypt as the
//! ciphertext arrives.

mod common;

use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, VecDeque},
    error::Error,
    fmt,
    rc::Rc,
    time::{Duration, SystemTime},
};

use base64::prelude::*;
use bytes::Bytes;
use futures::{
    executor::LocalPool,
    future::{self, FutureExt as _, LocalBoxFuture},
    stream::{self, LocalBoxStream},
    task::LocalSpawnExt as _,
    StreamExt as _, TryStreamExt as _,
};
use hmac::{Hmac, KeyInit as _};
use http::{header, HeaderMap, Method, StatusCode};
use libsignal_service::{
    attachment_cipher::{
        ciphertext_len, decrypt_in_place, encrypt_in_place, padded_len,
    },
    attachment_stream::{
        download_stream, upload_stream, AttachmentDecryptError,
        AttachmentDecryptor, AttachmentDigest, AttachmentEncryptor,
        DownloadStreamError, IncrementalMac, IntegrityCheck,
        InvalidIncrementalMac, PlaintextLengthMismatch, PlaintextSource,
        UploadSession, UploadStreamError, WithIncrementalMac,
    },
    cipher::ServiceCipher,
    prelude::AttachmentIdentifier,
    protocol::{
        incremental_mac::{calculate_chunk_size, Incremental},
        Aci, DeviceId, IdentityKeyPair, Pni,
    },
    push_service::{AttachmentUploadForm, PushService, ServiceError},
    sender::{AttachmentSpec, MessageSender},
    transport::{
        Clock, EndpointKind, HttpBody, HttpRequest, HttpResponse, Transport,
        TransportError, TransportErrorKind, WsConnect, WsUpgrade,
    },
    websocket::{Identified, Unidentified},
};
use sha2::{Digest as _, Sha256};
use url::Url;
use uuid::Uuid;

use common::{store::SyncStore, *};

type HmacSha256 = Hmac<Sha256>;

/// The AES key, then the MAC key, each byte different.
const KEY: [u8; 64] = {
    let mut key = [0; 64];
    let mut i = 0;
    while i < 64 {
        key[i] = 3 * i as u8 + 1;
        i += 1;
    }
    key
};
const IV: [u8; 16] = [
    0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b,
    0x3c, 0x2d, 0x1e, 0x0f,
];
const MIB: u64 = 1024 * 1024;

fn plaintext(len: usize) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect()
}

/// What `encrypt_in_place` makes of `plaintext` padded as Signal pads it.
fn in_memory(plaintext: &[u8]) -> Vec<u8> {
    let mut buffer = plaintext.to_vec();
    buffer.resize(padded_len(plaintext.len() as u64) as usize, 0);
    encrypt_in_place(IV, KEY, &mut buffer);
    buffer
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn mac_key() -> HmacSha256 {
    HmacSha256::new_from_slice(&KEY[32..]).unwrap()
}

/// libsignal's incremental MAC of `ciphertext` in `chunk_size` chunks, as
/// Signal-Desktop's `DigestingPassThrough` collects it.
fn reference_incremental_mac(ciphertext: &[u8], chunk_size: usize) -> Vec<u8> {
    let mut incremental = Incremental::new(mac_key(), chunk_size);
    let mut mac: Vec<u8> = incremental
        .update(ciphertext)
        .flat_map(|mac| mac.to_vec())
        .collect();
    mac.extend_from_slice(&incremental.finalize());
    mac
}

/// Encrypts `plaintext` through an encryptor in `piece`-byte updates, then
/// its padding in steps of at most `padding` bytes if given, else all of it in
/// `finish`. A padding step gives out whole blocks, no more than it took and
/// what waited of a block before it (and the IV, the first time), and leaves
/// `finish` only the last block and the MAC.
fn encrypt(
    plaintext: &[u8],
    piece: usize,
    padding: Option<usize>,
    incremental_mac: WithIncrementalMac,
) -> (Vec<u8>, AttachmentDigest) {
    let mut encryptor = AttachmentEncryptor::new(
        &KEY,
        IV,
        plaintext.len() as u64,
        incremental_mac,
    );
    assert_eq!(
        encryptor.padding_left(),
        padded_len(plaintext.len() as u64) - plaintext.len() as u64
    );
    let mut ciphertext = Vec::new();
    for part in plaintext.chunks(piece) {
        ciphertext.extend_from_slice(&encryptor.update(part).unwrap());
    }
    if let Some(max) = padding {
        while encryptor.padding_left() > 0 {
            let left = encryptor.padding_left();
            let iv = if ciphertext.is_empty() { 16 } else { 0 };
            let out = encryptor.pad(max).unwrap();
            assert_eq!(encryptor.padding_left(), left - left.min(max as u64));
            assert_eq!(out.len() % 16, 0, "whole blocks");
            assert!(
                out.len() <= iv + max.next_multiple_of(16),
                "{} bytes for {max} of padding",
                out.len()
            );
            ciphertext.extend_from_slice(&out);
        }
    }
    let (tail, digest) = encryptor.finish().unwrap();
    if padding.is_some() {
        assert_eq!(tail.len(), 16 + 32, "the last block and the MAC");
    }
    ciphertext.extend_from_slice(&tail);
    (ciphertext, digest)
}

/// The streaming encryptor makes the bytes the in-place cipher makes of the
/// padded plaintext under the same key and IV, whatever the updates' sizes
/// and whether its padding goes in bounded steps (also ones short of a block)
/// or in `finish`, and its digest is the SHA-256 of all of them.
#[test]
fn encryptor_matches_in_memory_cipher() {
    for len in [
        0, 1, 15, 16, 17, 540, 541, 542, 4_000, 65_535, 65_536, 200_003,
    ] {
        let plaintext = plaintext(len);
        let expected = in_memory(&plaintext);
        assert_eq!(ciphertext_len(len as u64), expected.len() as u64, "{len}");
        let pieces: &[usize] = if len <= 4_000 {
            &[1, 7, 16, 1_000, usize::MAX]
        } else {
            &[1_000, 65_536, usize::MAX]
        };
        for &piece in pieces {
            for padding in [None, Some(1), Some(15), Some(16), Some(1_000)] {
                let (ciphertext, digest) =
                    encrypt(&plaintext, piece, padding, WithIncrementalMac::No);
                assert!(
                    ciphertext == expected,
                    "{len} bytes in {piece}s, padding in {padding:?}s"
                );
                assert_eq!(
                    digest,
                    AttachmentDigest {
                        digest: sha256(&expected),
                        incremental_mac: None,
                    },
                    "{len} bytes in {piece}s, padding in {padding:?}s"
                );
            }
        }
        let encryptor = AttachmentEncryptor::new(
            &KEY,
            IV,
            len as u64,
            WithIncrementalMac::No,
        );
        assert_eq!(encryptor.ciphertext_len(), expected.len() as u64);
        assert_eq!(encryptor.plaintext_len(), len as u64);
    }

    // A plaintext of another length than the encryptor's.
    let mut encryptor =
        AttachmentEncryptor::new(&KEY, IV, 10, WithIncrementalMac::No);
    encryptor.update(&[1; 6]).unwrap();
    assert_eq!(
        encryptor.update(&[1; 5]),
        Err(PlaintextLengthMismatch {
            expected: 10,
            actual: 11
        })
    );
    let mut encryptor =
        AttachmentEncryptor::new(&KEY, IV, 10, WithIncrementalMac::No);
    encryptor.update(&[1; 9]).unwrap();
    assert_eq!(
        encryptor.pad(100).map(drop),
        Err(PlaintextLengthMismatch {
            expected: 10,
            actual: 9
        }),
        "no padding before the whole plaintext"
    );
    assert_eq!(
        encryptor.finish().map(drop),
        Err(PlaintextLengthMismatch {
            expected: 10,
            actual: 9
        })
    );
}

/// `⌊1.05^k⌋` for every `k` up to the first bucket past 100 MiB, computed
/// apart from the formula: `1.05^k` in fixed point with 64 fractional bits,
/// each step `× 21 / 20` rounded down, which leaves it less than 2⁻³² below
/// the true power after the 380 steps the range needs.
fn buckets() -> Vec<u64> {
    let mut power: u128 = 1 << 64;
    let mut buckets = Vec::new();
    loop {
        let fraction = power as u64;
        assert!(
            fraction < u64::MAX - (1 << 33),
            "1.05^{} is too close to an integer to tell its floor",
            buckets.len()
        );
        let bucket = (power >> 64) as u64;
        buckets.push(bucket);
        if bucket > 100 * MIB {
            return buckets;
        }
        power = power * 21 / 20;
    }
}

/// Signal's padding, `max(541, ⌊1.05^⌈log₁.₀₅ n⌉⌋)`, at every edge of every
/// bucket from 0 to past 100 MiB: a size up to a bucket's top pads to it, the
/// next byte to the next bucket's.
#[test]
fn padding_matches_signal_formula() {
    for size in 0..=541 {
        assert_eq!(padded_len(size), 541, "{size}");
    }
    let buckets = buckets();
    let first = buckets.iter().position(|&bucket| bucket >= 541).unwrap();
    assert_eq!(buckets[first], 541, "the floor is itself a bucket's top");
    for pair in buckets[first..].windows(2) {
        let (top, next) = (pair[0], pair[1]);
        assert_eq!(padded_len(top), top, "{top} tops its bucket");
        assert_eq!(padded_len(top - 1), top, "{} is below {top}", top - 1);
        assert_eq!(padded_len(top + 1), next, "{} is past {top}", top + 1);
    }
    assert!(padded_len(100 * MIB) > 100 * MIB);
    for size in [1_000, 1 << 20, 3 << 20, 100 * MIB] {
        assert_eq!(
            ciphertext_len(size),
            16 + (padded_len(size) / 16 + 1) * 16 + 32
        );
    }
}

/// With an incremental MAC the encryptor makes libsignal's over the whole
/// ciphertext, in the chunk size libsignal picks for its length, and
/// libsignal's validator takes it.
#[test]
fn incremental_mac_matches_libsignal() {
    for len in [100, 65_000, 3 * 65_536 + 123, 1_000_000] {
        let plaintext = plaintext(len);
        let ciphertext = in_memory(&plaintext);
        let chunk_size = calculate_chunk_size::<Sha256>(ciphertext.len());
        let expected = reference_incremental_mac(&ciphertext, chunk_size);

        for padding in [None, Some(4_000)] {
            let (made, digest) =
                encrypt(&plaintext, 10_000, padding, WithIncrementalMac::Yes);
            assert!(made == ciphertext, "{len}");
            assert_eq!(
                digest.incremental_mac,
                Some(IncrementalMac {
                    mac: expected.clone(),
                    chunk_size: chunk_size as u32,
                }),
                "{len}, padding in {padding:?}s"
            );
            assert_eq!(digest.digest, sha256(&ciphertext));
        }

        let (macs, rest) = expected.as_chunks::<32>();
        assert!(rest.is_empty());
        let mut validating =
            Incremental::new(mac_key(), chunk_size).validating(macs.iter());
        validating.update(&ciphertext).unwrap();
        validating.finalize().unwrap();
    }
}

/// Feeds `ciphertext` to `decryptor` in `piece`-byte updates; returns the
/// plaintext given out, and the error that stopped it.
fn decrypt(
    mut decryptor: AttachmentDecryptor,
    ciphertext: &[u8],
    piece: usize,
) -> (Vec<u8>, Result<(), AttachmentDecryptError>) {
    let mut plaintext = Vec::new();
    for part in ciphertext.chunks(piece) {
        match decryptor.update(part) {
            Ok(out) => plaintext.extend_from_slice(&out),
            Err(error) => return (plaintext, Err(error)),
        }
    }
    match decryptor.finish() {
        Ok(out) => {
            plaintext.extend_from_slice(&out);
            (plaintext, Ok(()))
        },
        Err(error) => (plaintext, Err(error)),
    }
}

fn new_decryptor(
    size: usize,
    integrity: IntegrityCheck,
    incremental_mac: Option<&IncrementalMac>,
) -> AttachmentDecryptor {
    AttachmentDecryptor::new(&KEY, size as u64, integrity, incremental_mac)
        .unwrap()
}

/// The decryptor gives back the plaintext, without the padding, in any
/// chunking, with or without an incremental MAC (also one in chunks that
/// aren't whole AES blocks, as libsignal picks for a large attachment), and
/// checked against a digest or a plaintext hash.
#[test]
fn decryptor_round_trips() {
    for len in [0, 1, 16, 541, 4_000, 300_000] {
        let plaintext = plaintext(len);
        let ciphertext = in_memory(&plaintext);
        let digest = IntegrityCheck::EncryptedDigest(sha256(&ciphertext));
        let hash = IntegrityCheck::PlaintextHash(sha256(&plaintext));
        let odd = IncrementalMac {
            mac: reference_incremental_mac(&ciphertext, 1_000),
            chunk_size: 1_000,
        };
        for piece in [1, 17, 4_096, usize::MAX] {
            if piece == 1 && len > 4_000 {
                continue;
            }
            for (integrity, incremental) in
                [(digest, None), (hash, None), (digest, Some(&odd))]
            {
                let decrypted = decrypt(
                    new_decryptor(len, integrity, incremental),
                    &ciphertext,
                    piece,
                );
                assert!(
                    decrypted.1.is_ok() && decrypted.0 == plaintext,
                    "{len} bytes in {piece}s, {integrity:?}, {:?}: {:?}",
                    incremental.map(|mac| mac.chunk_size),
                    decrypted.1
                );
            }
        }
    }
}

/// Every failure the decryptor reports at the end, each as its own error.
#[test]
fn decryptor_rejects_what_does_not_check() {
    let plaintext = plaintext(5_000);
    let ciphertext = in_memory(&plaintext);
    let digest = IntegrityCheck::EncryptedDigest(sha256(&ciphertext));
    let check = |ciphertext: &[u8], size: usize, integrity| {
        decrypt(new_decryptor(size, integrity, None), ciphertext, 1_000).1
    };
    assert_eq!(check(&ciphertext, 5_000, digest), Ok(()));

    let mut bad_mac = ciphertext.clone();
    *bad_mac.last_mut().unwrap() ^= 1;
    assert_eq!(
        check(&bad_mac, 5_000, digest),
        Err(AttachmentDecryptError::MacError)
    );
    let mut bad_block = ciphertext.clone();
    bad_block[100] ^= 1;
    assert_eq!(
        check(&bad_block, 5_000, digest),
        Err(AttachmentDecryptError::MacError)
    );
    assert_eq!(
        check(&ciphertext, 5_000, IntegrityCheck::EncryptedDigest([0; 32])),
        Err(AttachmentDecryptError::DigestMismatch)
    );
    assert_eq!(
        check(&ciphertext, 5_000, IntegrityCheck::PlaintextHash([0; 32])),
        Err(AttachmentDecryptError::PlaintextHashMismatch)
    );
    // A pointer that says more than the attachment holds, padding included.
    let padded = padded_len(5_000);
    assert_eq!(
        check(&ciphertext, padded as usize + 1, digest),
        Err(AttachmentDecryptError::PlaintextTooShort {
            size: padded + 1,
            plaintext: padded,
        })
    );
    // Shorter than an IV, a block and a MAC.
    assert_eq!(
        check(&ciphertext[..63], 0, digest),
        Err(AttachmentDecryptError::MacError)
    );
    // A MAC over a body that isn't whole blocks.
    let mut ragged = ciphertext[..ciphertext.len() - 32 - 8].to_vec();
    let mut mac = mac_key();
    hmac::Mac::update(&mut mac, &ragged);
    ragged.extend_from_slice(&hmac::Mac::finalize(mac).into_bytes());
    assert_eq!(
        check(
            &ragged,
            5_000,
            IntegrityCheck::EncryptedDigest(sha256(&ragged))
        ),
        Err(AttachmentDecryptError::PaddingError)
    );

    for incremental in [
        IncrementalMac {
            mac: vec![0; 64],
            chunk_size: 0,
        },
        IncrementalMac {
            mac: vec![0; 63],
            chunk_size: 1_000,
        },
        IncrementalMac {
            mac: Vec::new(),
            chunk_size: 1_000,
        },
    ] {
        assert_eq!(
            AttachmentDecryptor::new(&KEY, 5_000, digest, Some(&incremental))
                .map(drop),
            Err(InvalidIncrementalMac)
        );
    }
}

/// The decryptor takes no more ciphertext than the pointer's size allows,
/// [`ciphertext_len`] of it and 5 % more, as Signal-Desktop bounds a
/// download: a byte past that is refused, and an attachment far longer than
/// its pointer says fails there, its MAC and digest right though they are,
/// having given out no more than the size. An attachment its sender padded a
/// bucket up is within it.
#[test]
fn decryptor_refuses_ciphertext_past_the_size() {
    let plaintext = plaintext(100_000);
    let ciphertext = in_memory(&plaintext);
    let digest = IntegrityCheck::EncryptedDigest(sha256(&ciphertext));
    // Signal-Desktop's `expectedBytes * 1.05`.
    let limit = (ciphertext_len(1_000) as f64 * 1.05) as u64;

    let mut decryptor = new_decryptor(1_000, digest, None);
    assert_eq!(decryptor.ciphertext_limit(), limit);
    assert!(decryptor.update(&vec![0; limit as usize]).is_ok());
    assert_eq!(
        decryptor.update(&[0]),
        Err(AttachmentDecryptError::CiphertextTooLong {
            limit,
            length: limit + 1,
        })
    );

    let (out, end) =
        decrypt(new_decryptor(1_000, digest, None), &ciphertext, 100);
    assert_eq!(
        end,
        Err(AttachmentDecryptError::CiphertextTooLong {
            limit,
            length: (limit / 100 + 1) * 100,
        })
    );
    assert!(out.len() <= 1_000, "{}", out.len());
    assert!(out == plaintext[..out.len()]);
    let (_, end) =
        decrypt(new_decryptor(100_000, digest, None), &ciphertext, 100);
    assert_eq!(end, Ok(()), "the attachment is sound");

    let mut bucket_up = plaintext[..1_000].to_vec();
    bucket_up.resize(padded_len(padded_len(1_000) + 1) as usize, 0);
    encrypt_in_place(IV, KEY, &mut bucket_up);
    assert!(bucket_up.len() as u64 > ciphertext_len(1_000));
    assert!(bucket_up.len() as u64 <= limit);
    let (out, end) = decrypt(
        new_decryptor(
            1_000,
            IntegrityCheck::EncryptedDigest(sha256(&bucket_up)),
            None,
        ),
        &bucket_up,
        100,
    );
    assert_eq!(end, Ok(()));
    assert!(out == plaintext[..1_000]);
}

/// With an incremental MAC the decryptor gives out a chunk's plaintext only
/// once the chunk verified: a chunk that doesn't fails its update with how
/// much of the plaintext verified, and nothing of it, or after it, came out;
/// what came out before is the plaintext. A wrong MAC for a chunk fails the
/// same, and the last chunk fails at the end. Without one the same
/// corruption comes out decrypted, and only the end fails. A chunk that ends
/// inside an AES block, as libsignal's chunks of a large attachment mostly
/// do, leaves that block unverified, and a chunk of nothing but padding fails
/// at the attachment's size.
#[test]
fn decryptor_rejects_bad_chunk_mac_before_yielding() {
    let plaintext = plaintext(300_000);
    let ciphertext = in_memory(&plaintext);
    let chunk = calculate_chunk_size::<Sha256>(ciphertext.len());
    assert_eq!(chunk, 65_536);
    let incremental = IncrementalMac {
        mac: reference_incremental_mac(&ciphertext, chunk),
        chunk_size: chunk as u32,
    };
    let digest = IntegrityCheck::EncryptedDigest(sha256(&ciphertext));

    // Whatever comes out is verified: no byte of a chunk before its end.
    let mut decryptor = new_decryptor(300_000, digest, Some(&incremental));
    let mut out = 0;
    for (fed, part) in ciphertext.chunks(4_096).enumerate() {
        out += decryptor.update(part).unwrap().len();
        let fed = ((fed + 1) * 4_096).min(ciphertext.len());
        let verified = fed / chunk * chunk;
        assert!(out <= verified.saturating_sub(16), "{out} of {fed}");
    }
    out += decryptor.finish().unwrap().len();
    assert_eq!(out, 300_000);

    // A byte of the third chunk changed in transit.
    let mut corrupted = ciphertext.clone();
    corrupted[2 * chunk + 100] ^= 0x80;
    let offset = (2 * chunk - 16) as u64;
    let (out, end) = decrypt(
        new_decryptor(300_000, digest, Some(&incremental)),
        &corrupted,
        4_096,
    );
    assert_eq!(end, Err(AttachmentDecryptError::ChunkMacError { offset }));
    assert!(out.len() as u64 <= offset, "{}", out.len());
    assert!(
        out == plaintext[..out.len()],
        "the verified bytes are right"
    );

    // The second chunk's MAC is wrong.
    let mut wrong = incremental.clone();
    wrong.mac[32] ^= 1;
    let (out, end) = decrypt(
        new_decryptor(300_000, digest, Some(&wrong)),
        &ciphertext,
        4_096,
    );
    assert_eq!(
        end,
        Err(AttachmentDecryptError::ChunkMacError {
            offset: chunk as u64 - 16
        })
    );
    assert!(out.len() <= chunk - 16, "{}", out.len());

    // The last, short, chunk is checked at the end.
    let mut last = ciphertext.clone();
    let at = ciphertext.len() - 40;
    last[at] ^= 1;
    let (_, end) = decrypt(
        new_decryptor(300_000, digest, Some(&incremental)),
        &last,
        4_096,
    );
    let last_chunk = ciphertext.len() / chunk * chunk;
    assert_eq!(
        end,
        Err(AttachmentDecryptError::ChunkMacError {
            offset: last_chunk as u64 - 16
        })
    );

    // Without an incremental MAC the corruption comes out, and the MAC fails
    // at the end.
    let (out, end) =
        decrypt(new_decryptor(300_000, digest, None), &corrupted, 4_096);
    assert_eq!(end, Err(AttachmentDecryptError::MacError));
    assert!(out.len() > 2 * chunk);
    assert!(out[..2 * chunk - 16] == plaintext[..2 * chunk - 16]);
    assert!(
        out[2 * chunk - 16..2 * chunk + 100]
            != plaintext[2 * chunk - 16..2 * chunk + 100]
    );

    // Chunks of 65,550 bytes, 14 past a block: the same corruption is in the
    // third, which fails at 131,072, the plaintext of the blocks before the
    // one the second chunk ends in, not at its ciphertext's 131,100 less the
    // IV.
    let odd = IncrementalMac {
        mac: reference_incremental_mac(&ciphertext, 65_550),
        chunk_size: 65_550,
    };
    let (out, end) = decrypt(
        new_decryptor(300_000, digest, Some(&odd)),
        &corrupted,
        4_096,
    );
    assert_eq!(
        end,
        Err(AttachmentDecryptError::ChunkMacError { offset: 131_072 })
    );
    assert!(out.len() <= 131_072, "{}", out.len());
    assert!(out == plaintext[..out.len()]);

    // The last of a 130,000-byte attachment's chunks starts past it, in the
    // padding: its failure is at the size, after the whole attachment came
    // out verified.
    let ciphertext = in_memory(&plaintext[..130_000]);
    let chunk = calculate_chunk_size::<Sha256>(ciphertext.len());
    let last_chunk = (ciphertext.len() - 1) / chunk * chunk;
    assert!(last_chunk - 16 > 130_000, "{last_chunk}");
    let incremental = IncrementalMac {
        mac: reference_incremental_mac(&ciphertext, chunk),
        chunk_size: chunk as u32,
    };
    let mut padding = ciphertext.clone();
    padding[last_chunk + 100] ^= 1;
    let (out, end) = decrypt(
        new_decryptor(
            130_000,
            IntegrityCheck::EncryptedDigest(sha256(&ciphertext)),
            Some(&incremental),
        ),
        &padding,
        4_096,
    );
    assert_eq!(
        end,
        Err(AttachmentDecryptError::ChunkMacError { offset: 130_000 })
    );
    assert!(out == plaintext[..130_000]);
}

// An in-memory CDN2 and CDN3.

const GCS_START: &str =
    "https://cdn2.test/upload/start?X-Goog-Signature=secret";
const GCS_SESSIONS: &str = "upload.cdn2.test";
const TUS_LOCATION: &str = "https://cdn3.test/attachments";
const TUS_UPLOAD: &str = "https://cdn3.test/attachments/attachment-key";
const CDN_KEY: &str = "attachment-key";
const BEARER: &str = "Bearer token";

/// What happens to the next upload body the CDN reads.
#[derive(Clone, Copy, Debug)]
enum Fault {
    /// The connection breaks once the CDN took this many bytes of it.
    CutAfter(usize),
    /// The CDN takes the whole body, and its answer is lost.
    LoseAnswer,
    /// The CDN answers this status once it took this many bytes of it.
    FailAfter(usize, u16),
}

struct Upload {
    length: u64,
    bytes: Vec<u8>,
}

/// How the CDN's reading of a body ended.
#[derive(Clone, Copy)]
enum Ending {
    /// It answers as its protocol does.
    Answered,
    /// The connection broke, or the answer was lost.
    Broken,
    /// It answers this status instead.
    Status(u16),
}

/// CDN2 and CDN3 as Signal's clients meet them: on CDN2 a GCS resumable
/// session started at the form's signed location and taken in
/// `Content-Range` PUTs, its status a 308 with the `Range` it holds; on CDN3
/// TUS's creation with upload at the form's location, `HEAD` and `PATCH` at
/// the key under it. Each upload keeps the bytes it received; a request that
/// doesn't go on from them fails the test. WebSockets go to a
/// [`MemoryTransport`].
#[derive(Default)]
struct FakeCdn {
    sockets: MemoryTransport,
    sessions: RefCell<Vec<Upload>>,
    tus: RefCell<HashMap<String, Upload>>,
    faults: RefCell<VecDeque<Fault>>,
    /// How many of the next requests fail before a connection.
    refuse: Cell<usize>,
    /// Statuses the next CDN2 status queries answer, in place of the
    /// session's.
    status_faults: RefCell<VecDeque<u16>>,
    /// Answers for the next requests, in place of the CDN's.
    scripted: RefCell<VecDeque<Scripted>>,
    seen: RefCell<Vec<Seen>>,
    /// The longest chunk of a body the CDN read.
    longest_chunk: Cell<usize>,
}

/// A status and headers, with no body.
type Scripted = (u16, Vec<(&'static str, &'static str)>);

fn answer(status: u16, headers: &[(&str, String)]) -> HttpResponse {
    HttpResponse {
        status: StatusCode::from_u16(status).unwrap(),
        headers: headers
            .iter()
            .map(|(name, value)| {
                (
                    header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                    value.parse().unwrap(),
                )
            })
            .collect(),
        body: stream::empty().boxed_local(),
    }
}

fn closed() -> TransportError {
    TransportError::new(TransportErrorKind::Closed, FakeNetError)
}

fn text<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .unwrap_or_else(|| panic!("no {name}"))
        .to_str()
        .unwrap()
}

impl FakeCdn {
    async fn serve(
        &self,
        request: HttpRequest,
    ) -> Result<HttpResponse, TransportError> {
        let HttpRequest {
            method,
            url,
            headers,
            body,
            endpoint,
            timeout,
        } = request;
        assert!(!headers.contains_key(header::HOST), "the URL's authority");
        assert!(!headers.contains_key(header::CONTENT_LENGTH), "framing");
        assert!(headers
            .get(header::AUTHORIZATION)
            .is_none_or(|value| value.is_sensitive()));
        let mut seen = Seen {
            method: method.clone(),
            url: url.to_string(),
            headers: headers.clone(),
            body: Vec::new(),
            endpoint,
            timeout,
        };
        let refused = self.refuse.get() > 0;
        let scripted = if refused {
            None
        } else {
            self.scripted.borrow_mut().pop_front()
        };
        let outcome = if refused {
            self.refuse.set(self.refuse.get() - 1);
            Err(TransportError::new(
                TransportErrorKind::Connect,
                FakeNetError,
            ))
        } else if let Some((status, scripted)) = scripted {
            let scripted: Vec<_> = scripted
                .into_iter()
                .map(|(name, value)| (name, value.to_owned()))
                .collect();
            Ok(answer(status, &scripted))
        } else {
            match (method.as_str(), url.host_str().unwrap()) {
                ("POST", "cdn2.test") => {
                    assert_eq!(endpoint, EndpointKind::Cdn(2));
                    Ok(self.gcs_start(&url, &headers))
                },
                ("PUT", GCS_SESSIONS) => {
                    assert_eq!(endpoint, EndpointKind::Cdn(2));
                    self.gcs_put(&url, &headers, body, &mut seen).await
                },
                (method, "cdn3.test") => {
                    assert_eq!(endpoint, EndpointKind::Cdn(3));
                    assert_eq!(text(&headers, "tus-resumable"), "1.0.0");
                    assert_eq!(text(&headers, "authorization"), BEARER);
                    assert_eq!(
                        headers.get_all("upload-metadata").iter().count(),
                        1
                    );
                    match method {
                        "POST" => {
                            self.tus_create(&url, &headers, body, &mut seen)
                                .await
                        },
                        "HEAD" => Ok(self.tus_head(&url)),
                        "PATCH" => {
                            self.tus_patch(&url, &headers, body, &mut seen)
                                .await
                        },
                        other => panic!("{other} {url}"),
                    }
                },
                (method, host) => panic!("{method} to {host}: {url}"),
            }
        };
        self.seen.borrow_mut().push(seen);
        outcome
    }

    /// Reads an upload's body as the next fault leaves it.
    async fn take(&self, body: HttpBody) -> (Vec<u8>, Ending) {
        let fault = self.faults.borrow_mut().pop_front();
        let HttpBody::Stream { len, mut stream } = body else {
            panic!("an upload streams its body");
        };
        let stop = match fault {
            Some(Fault::CutAfter(at)) => Some((at, Ending::Broken)),
            Some(Fault::FailAfter(at, status)) => {
                Some((at, Ending::Status(status)))
            },
            Some(Fault::LoseAnswer) | None => None,
        };
        let mut taken = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.unwrap();
            self.longest_chunk
                .set(self.longest_chunk.get().max(chunk.len()));
            if let Some((at, ending)) = stop {
                if taken.len() + chunk.len() >= at {
                    taken.extend_from_slice(&chunk[..at - taken.len()]);
                    return (taken, ending);
                }
            }
            taken.extend_from_slice(&chunk);
        }
        assert_eq!(taken.len() as u64, len, "a body of its declared length");
        match fault {
            Some(Fault::LoseAnswer) => (taken, Ending::Broken),
            _ => (taken, Ending::Answered),
        }
    }

    fn gcs_start(&self, url: &Url, headers: &HeaderMap) -> HttpResponse {
        assert_eq!(url.as_str(), GCS_START);
        assert_eq!(text(headers, "x-goog-resumable"), "start");
        assert_eq!(text(headers, "content-type"), "application/octet-stream");
        let range = text(headers, "x-goog-content-length-range");
        let length = range.strip_prefix("1,").unwrap().parse().unwrap();
        let mut sessions = self.sessions.borrow_mut();
        sessions.push(Upload {
            length,
            bytes: Vec::new(),
        });
        let location = format!(
            "https://{GCS_SESSIONS}/session/{}?upload_id=up",
            sessions.len() - 1
        );
        answer(201, &[("location", location)])
    }

    async fn gcs_put(
        &self,
        url: &Url,
        headers: &HeaderMap,
        body: HttpBody,
        seen: &mut Seen,
    ) -> Result<HttpResponse, TransportError> {
        assert_eq!(url.query(), Some("upload_id=up"));
        let session: usize = url
            .path()
            .strip_prefix("/session/")
            .unwrap()
            .parse()
            .unwrap();
        let (length, held) = {
            let sessions = self.sessions.borrow();
            let upload = &sessions[session];
            (upload.length, upload.bytes.len() as u64)
        };
        let status = |held: u64| {
            if held == length {
                answer(200, &[])
            } else if held == 0 {
                answer(308, &[])
            } else {
                answer(308, &[("range", format!("bytes=0-{}", held - 1))])
            }
        };
        let range = text(headers, "content-range");
        if let Some(total) = range.strip_prefix("bytes */") {
            assert!(matches!(body, HttpBody::Empty), "a status has no body");
            assert_eq!(total, length.to_string());
            if let Some(failure) = self.status_faults.borrow_mut().pop_front() {
                return Ok(answer(failure, &[]));
            }
            return Ok(status(held));
        }
        assert_eq!(
            range,
            format!("bytes {held}-{}/{length}", length - 1),
            "a PUT goes on where the session ends"
        );
        let (bytes, ending) = self.take(body).await;
        seen.body = bytes.clone();
        let held = {
            let mut sessions = self.sessions.borrow_mut();
            sessions[session].bytes.extend_from_slice(&bytes);
            sessions[session].bytes.len() as u64
        };
        match ending {
            Ending::Answered => Ok(status(held)),
            Ending::Broken => Err(closed()),
            Ending::Status(failure) => Ok(answer(failure, &[])),
        }
    }

    async fn tus_create(
        &self,
        url: &Url,
        headers: &HeaderMap,
        body: HttpBody,
        seen: &mut Seen,
    ) -> Result<HttpResponse, TransportError> {
        assert_eq!(url.as_str(), TUS_LOCATION);
        assert!(!headers.contains_key("upload-defer-length"));
        assert_eq!(
            text(headers, "content-type"),
            "application/offset+octet-stream"
        );
        let metadata = text(headers, "upload-metadata");
        let key = BASE64_STANDARD
            .decode(metadata.strip_prefix("filename ").unwrap())
            .unwrap();
        let key = String::from_utf8(key).unwrap();
        let length = text(headers, "upload-length").parse().unwrap();
        self.tus.borrow_mut().insert(
            key.clone(),
            Upload {
                length,
                bytes: Vec::new(),
            },
        );
        self.tus_body(&key, body, seen, 201).await
    }

    fn tus_head(&self, url: &Url) -> HttpResponse {
        let key = url.path().strip_prefix("/attachments/").unwrap();
        match self.tus.borrow().get(key) {
            Some(upload) => answer(
                200,
                &[
                    ("upload-offset", upload.bytes.len().to_string()),
                    ("upload-length", upload.length.to_string()),
                ],
            ),
            None => answer(404, &[]),
        }
    }

    async fn tus_patch(
        &self,
        url: &Url,
        headers: &HeaderMap,
        body: HttpBody,
        seen: &mut Seen,
    ) -> Result<HttpResponse, TransportError> {
        let key = url.path().strip_prefix("/attachments/").unwrap();
        assert!(
            !headers.contains_key("upload-length"),
            "the creation set the length"
        );
        assert_eq!(
            text(headers, "content-type"),
            "application/offset+octet-stream"
        );
        let held = self.tus.borrow()[key].bytes.len();
        assert_eq!(text(headers, "upload-offset"), held.to_string());
        self.tus_body(key, body, seen, 204).await
    }

    async fn tus_body(
        &self,
        key: &str,
        body: HttpBody,
        seen: &mut Seen,
        status: u16,
    ) -> Result<HttpResponse, TransportError> {
        let (bytes, ending) = self.take(body).await;
        seen.body = bytes.clone();
        let held = {
            let mut tus = self.tus.borrow_mut();
            let upload = tus.get_mut(key).unwrap();
            upload.bytes.extend_from_slice(&bytes);
            assert!(upload.bytes.len() as u64 <= upload.length);
            upload.bytes.len()
        };
        match ending {
            Ending::Answered => {
                Ok(answer(status, &[("upload-offset", held.to_string())]))
            },
            Ending::Broken => Err(closed()),
            Ending::Status(failure) => Ok(answer(failure, &[])),
        }
    }

    /// The bytes CDN2's only session holds.
    fn gcs_bytes(&self) -> Vec<u8> {
        let sessions = self.sessions.borrow();
        assert_eq!(sessions.len(), 1, "one session");
        sessions[0].bytes.clone()
    }

    fn tus_bytes(&self) -> Vec<u8> {
        self.tus.borrow()[CDN_KEY].bytes.clone()
    }
}

impl Transport for FakeCdn {
    fn request(
        &self,
        request: HttpRequest,
    ) -> LocalBoxFuture<'_, Result<HttpResponse, TransportError>> {
        Box::pin(self.serve(request))
    }

    fn websocket(
        &self,
        request: WsConnect,
    ) -> LocalBoxFuture<'_, Result<WsUpgrade, TransportError>> {
        self.sockets.websocket(request)
    }
}

fn fake_cdn() -> (PushService, Rc<FakeCdn>) {
    let cdn = Rc::new(FakeCdn::default());
    let service =
        PushService::new(environment(), Some(credentials()), cdn.clone())
            .unwrap();
    (service, cdn)
}

fn gcs_form(upload_length: u64) -> AttachmentUploadForm {
    serde_json::from_value(serde_json::json!({
        "cdn": 2,
        "key": CDN_KEY,
        "headers": {
            "host": "cdn2.test",
            "x-goog-content-length-range": format!("1,{upload_length}"),
            "x-goog-resumable": "start",
        },
        "signedUploadLocation": GCS_START,
    }))
    .unwrap()
}

fn tus_form() -> AttachmentUploadForm {
    let metadata = format!("filename {}", BASE64_STANDARD.encode(CDN_KEY));
    serde_json::from_value(serde_json::json!({
        "cdn": 3,
        "key": CDN_KEY,
        "headers": {
            "Authorization": BEARER,
            "Upload-Metadata": metadata,
        },
        "signedUploadLocation": TUS_LOCATION,
    }))
    .unwrap()
}

#[derive(Debug)]
struct SourceFailure;

impl fmt::Display for SourceFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the source failed")
    }
}

impl Error for SourceFailure {}

/// A plaintext in `piece`-byte chunks that records where it is read from,
/// and fails from byte `fail_at` on if set.
struct Source {
    plaintext: Bytes,
    piece: usize,
    reads: Vec<u64>,
    fail_at: Option<usize>,
}

impl Source {
    fn new(plaintext: &[u8], piece: usize) -> Self {
        Self {
            plaintext: Bytes::copy_from_slice(plaintext),
            piece,
            reads: Vec::new(),
            fail_at: None,
        }
    }
}

impl PlaintextSource for Source {
    type Error = SourceFailure;

    fn read_from(
        &mut self,
        offset: u64,
    ) -> LocalBoxStream<'_, Result<Bytes, SourceFailure>> {
        self.reads.push(offset);
        let start = offset as usize;
        let rest = self.plaintext.slice(start..);
        let (piece, fail_at) = (self.piece, self.fail_at);
        stream::iter((0..rest.len()).step_by(piece).map(move |at| {
            if fail_at.is_some_and(|fail_at| start + at >= fail_at) {
                return Err(SourceFailure);
            }
            Ok(rest.slice(at..rest.len().min(at + piece)))
        }))
        .boxed_local()
    }
}

/// A clock whose waits end at once; it keeps each wait asked for, in order.
#[derive(Default)]
struct Waits(RefCell<Vec<Duration>>);

impl Clock for Waits {
    fn now(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }

    fn sleep(&self, duration: Duration) -> LocalBoxFuture<'static, ()> {
        self.0.borrow_mut().push(duration);
        future::ready(()).boxed_local()
    }
}

impl Waits {
    /// The waits asked for since the last call.
    fn take(&self) -> Vec<Duration> {
        self.0.take()
    }
}

/// The waits between a transfer's resumes, by their seconds.
fn secs<const N: usize>(seconds: [u64; N]) -> Vec<Duration> {
    seconds.into_iter().map(Duration::from_secs).collect()
}

/// Uploads `plaintext` with `form` to `cdn` from a source of `piece`-byte
/// chunks, waiting on `clock`; returns the outcome, the source and the
/// progress reported.
async fn upload(
    service: &PushService,
    clock: &dyn Clock,
    form: AttachmentUploadForm,
    plaintext: &[u8],
    piece: usize,
) -> (
    Result<AttachmentDigest, UploadStreamError<SourceFailure>>,
    Source,
    Vec<u64>,
) {
    let mut session = UploadSession::new(
        form,
        &KEY,
        IV,
        plaintext.len() as u64,
        WithIncrementalMac::No,
    )
    .unwrap();
    let mut source = Source::new(plaintext, piece);
    let mut reports = Vec::new();
    let outcome =
        upload_stream(service, clock, &mut session, &mut source, |at| {
            reports.push(at)
        })
        .await;
    (outcome, source, reports)
}

fn header<'a>(seen: &'a Seen, name: &str) -> Option<&'a str> {
    seen.headers.get(name).map(|value| value.to_str().unwrap())
}

/// Progress only grows, and ends at the upload's length.
fn assert_progress(reports: &[u64], length: usize) {
    assert!(
        reports.windows(2).all(|pair| pair[0] < pair[1]),
        "{reports:?}"
    );
    assert_eq!(reports.last(), Some(&(length as u64)));
}

/// A TUS upload whose connection breaks goes on where the CDN's copy ends:
/// the creation names the whole length (Signal-Desktop's creation with
/// upload, not a deferred length), the `HEAD` at the key gives the offset,
/// the `PATCH` sends the rest from it and names no length, and the digest is
/// the whole ciphertext's, not the rest's. The encryptor goes on from a copy
/// it kept before the offset, so the plaintext is read again from there,
/// not from its start. The break moved the upload, so it goes on at once.
#[tokio::test]
async fn tus_resume_continues_offset_with_total_length() {
    let plaintext = plaintext(3 * MIB as usize);
    let expected = in_memory(&plaintext);
    let cut = 2 * MIB as usize + 300_000;
    let (service, cdn) = fake_cdn();
    cdn.faults.borrow_mut().push_back(Fault::CutAfter(cut));

    let waits = Waits::default();
    let (outcome, source, reports) =
        upload(&service, &waits, tus_form(), &plaintext, 65_536).await;
    assert_eq!(
        outcome.unwrap(),
        AttachmentDigest {
            digest: sha256(&expected),
            incremental_mac: None,
        }
    );
    assert!(cdn.tus_bytes() == expected, "the CDN holds the ciphertext");
    assert_progress(&reports, expected.len());
    assert_eq!(waits.take(), secs([]));

    let seen = cdn.seen.take();
    let [create, head, patch] = &seen[..] else {
        panic!("{} requests", seen.len());
    };
    assert_eq!(
        (&create.method, &*create.url),
        (&Method::POST, TUS_LOCATION)
    );
    assert_eq!(
        header(create, "upload-length"),
        Some(&*expected.len().to_string())
    );
    assert_eq!(
        header(create, "upload-metadata"),
        Some(&*format!("filename {}", BASE64_STANDARD.encode(CDN_KEY)))
    );
    assert_eq!(create.body.len(), cut);
    assert_eq!((&head.method, &*head.url), (&Method::HEAD, TUS_UPLOAD));
    assert_eq!((&patch.method, &*patch.url), (&Method::PATCH, TUS_UPLOAD));
    assert_eq!(header(patch, "upload-offset"), Some(&*cut.to_string()));
    assert!(patch.body == expected[cut..]);

    let &[0, again] = source.reads.as_slice() else {
        panic!("{:?}", source.reads);
    };
    assert!(again > 0 && again <= cut as u64, "{again}");
    assert!(cut as u64 - again <= 2 * MIB, "{again}");
}

/// The padding goes to the CDN in pieces no longer than the plaintext's, not
/// in one, and an upload broken inside it goes on from a copy of the
/// encryptor kept there, reading none of the plaintext again: a bucket's top
/// and a byte below 3 MiB pads by 5 % (152 KB), across the 3 MiB mark where
/// the upload keeps a copy.
#[tokio::test]
async fn an_upload_pads_in_pieces_and_resumes_inside_the_padding() {
    let len = padded_len(3 * MIB - 100_000) + 1;
    assert!(16 + len < 3 * MIB && 16 + padded_len(len) > 3 * MIB);
    let plaintext = plaintext(len as usize);
    let expected = in_memory(&plaintext);
    let cut = expected.len() - 10_000;
    let (service, cdn) = fake_cdn();
    cdn.faults.borrow_mut().push_back(Fault::CutAfter(cut));

    let waits = Waits::default();
    let (outcome, source, reports) =
        upload(&service, &waits, tus_form(), &plaintext, 65_536).await;
    assert_eq!(outcome.unwrap().digest, sha256(&expected));
    assert!(cdn.tus_bytes() == expected, "the CDN holds the ciphertext");
    assert_progress(&reports, expected.len());
    assert_eq!(source.reads, [0, len], "again from the plaintext's end");
    assert!(
        cdn.longest_chunk.get() <= 65_536 + 16,
        "a chunk of {} bytes",
        cdn.longest_chunk.get()
    );
    let seen = cdn.seen.take();
    let [_create, _head, patch] = &seen[..] else {
        panic!("{} requests", seen.len());
    };
    assert_eq!(header(patch, "upload-offset"), Some(&*cut.to_string()));
    assert!(patch.body == expected[cut..]);
}

/// A TUS creation that never reached the CDN (a `HEAD` at the key finds no
/// upload) is made again, after the first wait: it moved nothing.
#[tokio::test]
async fn tus_creation_that_was_lost_is_made_again() {
    let plaintext = plaintext(10_000);
    let expected = in_memory(&plaintext);
    let (service, cdn) = fake_cdn();
    cdn.refuse.set(1);
    let waits = Waits::default();
    let (outcome, _, _) =
        upload(&service, &waits, tus_form(), &plaintext, 4_096).await;
    assert_eq!(outcome.unwrap().digest, sha256(&expected));
    assert!(cdn.tus_bytes() == expected);
    let seen = cdn.seen.take();
    let methods: Vec<_> = seen.iter().map(|seen| seen.method.clone()).collect();
    assert_eq!(methods, [Method::POST, Method::HEAD, Method::POST]);
    assert_eq!(waits.take(), secs([1]));
}

/// A GCS upload whose connection breaks asks for the session's status, a
/// `PUT` of `bytes */<length>`, and goes on after the 308's `Range`:
/// `Content-Range: bytes <next>-<last>/<length>` with only the rest, at the
/// session the start's `Location` named, on its own host. The digest is the
/// whole ciphertext's. The break moved the upload, so it goes on at once.
#[tokio::test]
async fn gcs_resume_uses_308_range() {
    let plaintext = plaintext(300_000);
    let expected = in_memory(&plaintext);
    let length = expected.len();
    let cut = 100_000;
    let (service, cdn) = fake_cdn();
    cdn.faults.borrow_mut().push_back(Fault::CutAfter(cut));

    let waits = Waits::default();
    let (outcome, source, reports) =
        upload(&service, &waits, gcs_form(length as u64), &plaintext, 4_000)
            .await;
    assert_eq!(outcome.unwrap().digest, sha256(&expected));
    assert!(cdn.gcs_bytes() == expected, "the CDN holds the ciphertext");
    assert_progress(&reports, length);
    assert_eq!(waits.take(), secs([]));

    let seen = cdn.seen.take();
    let [start, first, status, rest] = &seen[..] else {
        panic!("{} requests", seen.len());
    };
    assert_eq!((&start.method, &*start.url), (&Method::POST, GCS_START));
    assert_eq!(header(start, "x-goog-resumable"), Some("start"));
    assert_eq!(header(start, "host"), None, "the URL's authority");
    let session = format!("https://{GCS_SESSIONS}/session/0?upload_id=up");
    assert_eq!((&first.method, &first.url), (&Method::PUT, &session));
    assert_eq!(
        header(first, "content-range"),
        Some(&*format!("bytes 0-{}/{length}", length - 1))
    );
    assert_eq!(first.body.len(), cut);
    assert_eq!((&status.method, &status.url), (&Method::PUT, &session));
    assert_eq!(
        header(status, "content-range"),
        Some(&*format!("bytes */{length}"))
    );
    assert!(status.body.is_empty());
    assert_eq!((&rest.method, &rest.url), (&Method::PUT, &session));
    assert_eq!(
        header(rest, "content-range"),
        Some(&*format!("bytes {cut}-{}/{length}", length - 1))
    );
    assert!(rest.body == expected[cut..]);
    // Under a MiB the encryptor keeps no copy along the way.
    assert_eq!(source.reads, [0, 0]);
}

/// A GCS upload whose answer was lost after the CDN took all of it: the
/// status says 200, so no body goes again, and the digest is still the whole
/// ciphertext's, the encryptor run to the end without sending.
#[tokio::test]
async fn gcs_complete_upload_is_not_sent_again() {
    let plaintext = plaintext(300_000);
    let expected = in_memory(&plaintext);
    let length = expected.len();
    let (service, cdn) = fake_cdn();
    cdn.faults.borrow_mut().push_back(Fault::LoseAnswer);

    let (outcome, _, reports) = upload(
        &service,
        &Waits::default(),
        gcs_form(length as u64),
        &plaintext,
        4_000,
    )
    .await;
    assert_eq!(
        outcome.unwrap(),
        AttachmentDigest {
            digest: sha256(&expected),
            incremental_mac: None,
        }
    );
    assert!(cdn.gcs_bytes() == expected);
    assert_progress(&reports, length);
    let seen = cdn.seen.take();
    let [_start, whole, status] = &seen[..] else {
        panic!("{} requests", seen.len());
    };
    assert_eq!(whole.body.len(), length);
    assert_eq!(
        header(status, "content-range"),
        Some(&*format!("bytes */{length}"))
    );
    assert!(status.body.is_empty(), "nothing sent again");
}

/// The same for TUS: a `HEAD` that finds every byte ends the upload.
#[tokio::test]
async fn tus_complete_upload_is_not_sent_again() {
    let plaintext = plaintext(70_000);
    let expected = in_memory(&plaintext);
    let (service, cdn) = fake_cdn();
    cdn.faults.borrow_mut().push_back(Fault::LoseAnswer);
    let (outcome, _, _) =
        upload(&service, &Waits::default(), tus_form(), &plaintext, 4_000)
            .await;
    assert_eq!(outcome.unwrap().digest, sha256(&expected));
    let seen = cdn.seen.take();
    let methods: Vec<_> = seen.iter().map(|seen| seen.method.clone()).collect();
    assert_eq!(methods, [Method::POST, Method::HEAD]);
}

/// An upload goes on after interruptions as long as they move it on, and
/// gives up after four tries in a row that moved nothing, with the last's
/// error: before the second, third and fourth it waits 1, 2 and 3 s on its
/// clock, and nothing goes out before a wait ends. Progress starts the count
/// again.
#[test]
fn an_upload_gives_up_after_three_stalled_resumes() {
    let mut pool = LocalPool::new();
    let plaintext = plaintext(10_000);
    let expected = in_memory(&plaintext);
    let length = expected.len() as u64;
    let clock = Rc::new(ManualClock::default());
    let (service, cdn) = fake_cdn();
    cdn.refuse.set(4);
    let outcome = pool
        .spawner()
        .spawn_local_with_handle({
            let (clock, plaintext) = (clock.clone(), plaintext.clone());
            async move {
                let form = gcs_form(length);
                upload(&service, &*clock, form, &plaintext, 4_096).await.0
            }
        })
        .unwrap();
    for (tries, wait) in (1..).zip(secs([1, 2, 3])) {
        pool.run_until_stalled();
        assert_eq!(cdn.seen.borrow().len(), tries, "a try, then a wait");
        clock.advance(wait - Duration::from_millis(1));
        pool.run_until_stalled();
        assert_eq!(cdn.seen.borrow().len(), tries, "nothing before it ends");
        clock.advance(Duration::from_millis(1));
    }
    match pool.run_until(outcome) {
        Err(UploadStreamError::Service(ServiceError::Transport(error))) => {
            assert_eq!(error.kind(), TransportErrorKind::Connect)
        },
        other => panic!("{other:?}"),
    }
    assert_eq!(cdn.seen.take().len(), 4, "the first try and three more");
    assert_eq!(clock.asked(), secs([1, 2, 3]));

    // Breaks, each after more of the body, neither stop it nor wait.
    let (service, cdn) = fake_cdn();
    cdn.faults.borrow_mut().extend([Fault::CutAfter(1_000); 4]);
    let waits = Waits::default();
    let (outcome, _, _) =
        pool.run_until(upload(&service, &waits, tus_form(), &plaintext, 4_096));
    assert_eq!(outcome.unwrap().digest, sha256(&expected));
    assert!(cdn.tus_bytes() == expected);
    assert_eq!(waits.take(), secs([]));

    // Two refused starts wait 1 and 2 s; a break after part of the body goes
    // on at once, and the try after it, which moved nothing, waits 1 s again.
    let (service, cdn) = fake_cdn();
    cdn.refuse.set(2);
    cdn.faults
        .borrow_mut()
        .extend([Fault::CutAfter(1_000), Fault::CutAfter(0)]);
    let (outcome, _, _) = pool.run_until(upload(
        &service,
        &waits,
        gcs_form(length),
        &plaintext,
        4_096,
    ));
    assert_eq!(outcome.unwrap().digest, sha256(&expected));
    assert!(cdn.gcs_bytes() == expected);
    assert_eq!(waits.take(), secs([1, 2, 1]));
}

/// An interruption counts against the upload only once the CDN's answer
/// shows that it moved nothing, and a question the CDN leaves unanswered
/// counts apart: after three tries that moved nothing, a fourth whose answer
/// was lost once the CDN took every byte is asked about, not given up on,
/// and its digest comes back with nothing sent again.
#[tokio::test]
async fn an_upload_asks_the_cdn_before_it_counts_a_stall() {
    let plaintext = plaintext(10_000);
    let expected = in_memory(&plaintext);
    let length = expected.len();
    let waits = Waits::default();

    // CDN2: three session starts refused, then the whole body, its answer
    // lost; the status says the session holds every byte.
    let (service, cdn) = fake_cdn();
    cdn.refuse.set(3);
    cdn.faults.borrow_mut().push_back(Fault::LoseAnswer);
    let (outcome, _, _) =
        upload(&service, &waits, gcs_form(length as u64), &plaintext, 4_096)
            .await;
    assert_eq!(outcome.unwrap().digest, sha256(&expected));
    assert!(cdn.gcs_bytes() == expected);
    let seen = cdn.seen.take();
    let [.., whole, status] = &seen[..] else {
        panic!("{} requests", seen.len());
    };
    assert_eq!(
        seen.len(),
        6,
        "three refusals, the start, the body, a status"
    );
    assert_eq!(whole.body.len(), length);
    assert_eq!(
        header(status, "content-range"),
        Some(&*format!("bytes */{length}"))
    );
    assert!(status.body.is_empty(), "nothing sent again");
    assert_eq!(waits.take(), secs([1, 2, 3]));

    // CDN3: the creation refused, then two `HEAD`s refused, which count
    // apart; a `HEAD` that finds no upload shows the creation moved nothing,
    // and the creation made again takes every byte and loses its answer.
    let (service, cdn) = fake_cdn();
    cdn.refuse.set(3);
    cdn.faults.borrow_mut().push_back(Fault::LoseAnswer);
    let (outcome, _, _) =
        upload(&service, &waits, tus_form(), &plaintext, 4_096).await;
    assert_eq!(outcome.unwrap().digest, sha256(&expected));
    assert!(cdn.tus_bytes() == expected);
    let seen = cdn.seen.take();
    let methods: Vec<_> = seen.iter().map(|seen| seen.method.clone()).collect();
    assert_eq!(
        methods,
        [
            Method::POST,
            Method::HEAD,
            Method::HEAD,
            Method::HEAD,
            Method::POST,
            Method::HEAD
        ]
    );
    assert_eq!(waits.take(), secs([1, 2, 1]));
}

/// A session goes on in a later call, whose progress starts from what the
/// CDN holds, though the call before heard as much: one that handed over
/// every byte, lost the answer and was refused the status (a 429, the
/// caller's to wait out) leaves the upload complete, and the next call's
/// status says so to its progress.
#[tokio::test]
async fn a_later_call_hears_progress_from_what_the_cdn_holds() {
    let plaintext = plaintext(10_000);
    let expected = in_memory(&plaintext);
    let length = expected.len() as u64;
    let (service, cdn) = fake_cdn();
    cdn.faults.borrow_mut().push_back(Fault::LoseAnswer);
    cdn.status_faults.borrow_mut().push_back(429);
    let waits = Waits::default();
    let mut session = UploadSession::new(
        gcs_form(length),
        &KEY,
        IV,
        10_000,
        WithIncrementalMac::No,
    )
    .unwrap();
    let mut source = Source::new(&plaintext, 4_096);

    let mut first = Vec::new();
    let outcome =
        upload_stream(&service, &waits, &mut session, &mut source, |at| {
            first.push(at)
        })
        .await;
    assert!(
        matches!(
            outcome,
            Err(UploadStreamError::Service(
                ServiceError::RateLimitExceeded { .. }
            ))
        ),
        "{outcome:?}"
    );
    assert_progress(&first, length as usize);

    let mut second = Vec::new();
    let digest =
        upload_stream(&service, &waits, &mut session, &mut source, |at| {
            second.push(at)
        })
        .await
        .unwrap();
    assert_eq!(digest.digest, sha256(&expected));
    assert_eq!(second, [length]);
    assert!(cdn.gcs_bytes() == expected);
    assert_eq!(waits.take(), secs([]));
}

/// On CDN2 a request that timed out (408) or a server's failure (5xx), to a
/// body or to the status after it, is one Google Cloud Storage's resumable
/// uploads go on after: the upload asks for the status and goes on from the
/// session's `Range`, a status that failed counting as unanswered. A CDN2
/// that keeps failing ends the upload with its status after the fourth try
/// that moved nothing. On CDN3 such a status ends the upload at once, as
/// Signal-Desktop's TUS does.
#[tokio::test]
async fn gcs_resumes_after_a_server_error() {
    let plaintext = plaintext(300_000);
    let expected = in_memory(&plaintext);
    let length = expected.len();
    let waits = Waits::default();
    for failure in [408, 500, 503] {
        let (service, cdn) = fake_cdn();
        cdn.faults
            .borrow_mut()
            .push_back(Fault::FailAfter(100_000, failure));
        cdn.status_faults.borrow_mut().push_back(failure);
        let (outcome, _, reports) = upload(
            &service,
            &waits,
            gcs_form(length as u64),
            &plaintext,
            4_000,
        )
        .await;
        assert_eq!(outcome.unwrap().digest, sha256(&expected), "{failure}");
        assert!(cdn.gcs_bytes() == expected);
        assert_progress(&reports, length);
        let seen = cdn.seen.take();
        let [_start, first, failed, status, rest] = &seen[..] else {
            panic!("{} requests", seen.len());
        };
        assert_eq!(first.body.len(), 100_000);
        for query in [failed, status] {
            assert_eq!(
                header(query, "content-range"),
                Some(&*format!("bytes */{length}"))
            );
        }
        assert_eq!(
            header(rest, "content-range"),
            Some(&*format!("bytes 100000-{}/{length}", length - 1))
        );
        assert!(rest.body == expected[100_000..]);
        // The status that failed waits before it is asked again; the body
        // moved the upload, so the rest goes at once.
        assert_eq!(waits.take(), secs([1]));
    }

    let (service, cdn) = fake_cdn();
    cdn.faults
        .borrow_mut()
        .extend([Fault::FailAfter(0, 503); 4]);
    let (outcome, _, _) =
        upload(&service, &waits, gcs_form(length as u64), &plaintext, 4_000)
            .await;
    match outcome {
        Err(UploadStreamError::Service(
            ServiceError::UnhandledResponseCode { status, .. },
        )) => assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE),
        other => panic!("{other:?}"),
    }
    assert_eq!(cdn.seen.take().len(), 9, "the start, four bodies, statuses");
    assert_eq!(waits.take(), secs([1, 2, 3]));

    let (service, cdn) = fake_cdn();
    cdn.faults
        .borrow_mut()
        .push_back(Fault::FailAfter(1_000, 503));
    let (outcome, _, _) =
        upload(&service, &waits, tus_form(), &plaintext, 4_000).await;
    match outcome {
        Err(UploadStreamError::Service(
            ServiceError::UnhandledResponseCode { status, .. },
        )) => assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE),
        other => panic!("{other:?}"),
    }
    assert_eq!(cdn.seen.take().len(), 1);
    assert_eq!(waits.take(), secs([]));
}

/// A source that fails ends the upload with its error at once.
#[tokio::test]
async fn a_source_failure_ends_the_upload() {
    let plaintext = plaintext(10_000);
    let (service, cdn) = fake_cdn();
    let mut session = UploadSession::new(
        tus_form(),
        &KEY,
        IV,
        10_000,
        WithIncrementalMac::No,
    )
    .unwrap();
    let mut source = Source::new(&plaintext, 1_000);
    source.fail_at = Some(5_000);
    let waits = Waits::default();
    let outcome =
        upload_stream(&service, &waits, &mut session, &mut source, |_| {})
            .await
            .map(drop);
    assert!(
        matches!(outcome, Err(UploadStreamError::Source(SourceFailure))),
        "{outcome:?}"
    );
    // The creation, dropped while the CDN read its body, was the only try.
    assert!(cdn.seen.take().is_empty());
    assert_eq!(source.reads, [0]);

    // One that ends short of its length fails it as well.
    let (service, _) = fake_cdn();
    let mut session = UploadSession::new(
        tus_form(),
        &KEY,
        IV,
        20_000,
        WithIncrementalMac::No,
    )
    .unwrap();
    let mut source = Source::new(&plaintext, 1_000);
    let outcome =
        upload_stream(&service, &waits, &mut session, &mut source, |_| {})
            .await
            .map(drop);
    assert!(
        matches!(
            outcome,
            Err(UploadStreamError::PlaintextLength(
                PlaintextLengthMismatch {
                    expected: 20_000,
                    actual: 10_000
                }
            ))
        ),
        "{outcome:?}"
    );
}

/// An upload's 429 keeps its `Retry-After`, as a download's does.
#[tokio::test]
async fn a_cdn_upload_keeps_a_429s_wait() {
    let (service, cdn) = fake_cdn();
    cdn.scripted
        .borrow_mut()
        .push_back((429, vec![("retry-after", "120")]));
    let (outcome, _, _) = upload(
        &service,
        &Waits::default(),
        gcs_form(ciphertext_len(100)),
        &plaintext(100),
        100,
    )
    .await;
    assert!(
        matches!(
            outcome,
            Err(UploadStreamError::Service(
                ServiceError::RateLimitExceeded { retry_after: Some(wait) }
            )) if wait == Duration::from_secs(120)
        ),
        "{outcome:?}"
    );
}

/// The form's `host` names its location's: it goes as the URL's authority,
/// never as a header, and a form whose `host` names another is refused. Only
/// CDN2 and CDN3 take these uploads.
#[test]
fn an_upload_forms_host_is_its_locations() {
    let session =
        |form| UploadSession::new(form, &KEY, IV, 100, WithIncrementalMac::No);
    let mut form = gcs_form(ciphertext_len(100));
    form.headers.insert("host".into(), "elsewhere.test".into());
    assert!(matches!(
        session(form),
        Err(ServiceError::InvalidFrame { .. })
    ));
    let mut form = gcs_form(ciphertext_len(100));
    form.headers.insert("host".into(), "CDN2.test".into());
    session(form).unwrap();

    let mut form = tus_form();
    form.cdn = 0;
    assert!(matches!(
        session(form),
        Err(ServiceError::UnknownCdnVersion(0))
    ));
}

/// What an upload logs leaves out its credentials: the form's header values
/// and its location's user, query and fragment, the encryptor's keys, and
/// the CDN3 `Authorization`, which every request marks sensitive.
#[tokio::test]
async fn upload_credentials_stay_out_of_debug_output() {
    let form = AttachmentUploadForm {
        cdn: 3,
        key: CDN_KEY.into(),
        headers: HashMap::from([("Authorization".into(), BEARER.into())]),
        signed_upload_location:
            "https://uploader:secret@cdn3.test:8443/attachments?sig=secret#secret"
                .parse()
                .unwrap(),
    };
    assert_eq!(
        format!("{form:?}"),
        "AttachmentUploadForm { cdn: 3, key: \"attachment-key\", \
         headers: [\"Authorization\"], \
         signed_upload_location: https://cdn3.test:8443/attachments }"
    );
    let encryptor =
        AttachmentEncryptor::new(&KEY, IV, 100, WithIncrementalMac::No);
    assert_eq!(
        format!("{encryptor:?}"),
        "AttachmentEncryptor { plaintext_len: 100, consumed: 0, emitted: 0, \
         incremental_mac: false, .. }"
    );
    let session =
        UploadSession::new(form, &KEY, IV, 100, WithIncrementalMac::No)
            .unwrap();
    assert_eq!(
        format!("{session:?}"),
        format!(
            "UploadSession {{ cdn: 3, key: \"attachment-key\", \
             upload_length: {}, held: Some(0), .. }}",
            ciphertext_len(100)
        )
    );

    let (service, cdn) = fake_cdn();
    let (outcome, _, _) = upload(
        &service,
        &Waits::default(),
        tus_form(),
        &plaintext(100),
        100,
    )
    .await;
    outcome.unwrap();
    for seen in cdn.seen.take() {
        assert!(
            seen.headers[header::AUTHORIZATION].is_sensitive(),
            "{} {}",
            seen.method,
            seen.url
        );
    }
}

/// lss's in-memory upload goes the same way: the form asked for over the
/// socket with the ciphertext's length, the upload to CDN3, and a pointer
/// whose digest is the ciphertext the CDN holds, which decrypts to the
/// contents.
#[test]
fn an_attachment_in_memory_uploads_through_a_session() {
    let mut pool = LocalPool::new();
    let spawner = pool.spawner();
    let clock = Rc::new(ManualClock::default());
    let (service, cdn) = fake_cdn();
    let mut server = cdn.sockets.accept_socket(&[]);
    let _unidentified_server = cdn.sockets.accept_socket(&[]);
    let (identified, task) = pool
        .run_until(service.ws::<Identified>(
            "/v1/websocket/",
            "/v1/keepalive",
            &[],
            Some(credentials()),
            &mut rand::rng(),
            clock.clone(),
        ))
        .unwrap();
    spawner.spawn_local(task.map(drop)).unwrap();
    let (unidentified, task) = pool
        .run_until(service.ws::<Unidentified>(
            "/v1/websocket/",
            "/v1/keepalive",
            &[],
            None,
            &mut rand::rng(),
            clock.clone(),
        ))
        .unwrap();
    spawner.spawn_local(task.map(drop)).unwrap();
    let account = IdentityKeyPair::generate(&mut rand::rng());
    let store = SyncStore::new(account, 11);
    let aci = Aci::from(ACI);
    let device = DeviceId::new(2).unwrap();
    let cipher =
        ServiceCipher::new(store.clone(), vec![], aci.into(), device, clock);
    let mut sender = MessageSender::new(
        identified,
        unidentified,
        service,
        cipher,
        store,
        aci,
        Pni::from(Uuid::from_u128(0x9e)),
        account,
        None,
        device,
    );
    let contents = plaintext(70_000);
    let spec = AttachmentSpec {
        content_type: "image/png".into(),
        length: contents.len(),
        file_name: None,
        preview: None,
        voice_note: None,
        borderless: None,
        width: None,
        height: None,
        caption: None,
        blur_hash: None,
    };
    let form = serde_json::json!({
        "cdn": 3,
        "key": CDN_KEY,
        "headers": { "Authorization": BEARER },
        "signedUploadLocation": TUS_LOCATION,
    });
    let (pointer, request) = pool.run_until(future::join(
        sender.upload_attachment(spec, contents.clone(), &mut rand::rng()),
        async {
            let request = sent_request(server.next_sent().await);
            server.respond(request.id(), 200, form.to_string().as_bytes());
            request
        },
    ));
    assert_eq!(
        request.path(),
        format!(
            "/v4/attachments/form/upload?uploadLength={}",
            ciphertext_len(70_000)
        )
    );
    let pointer = pointer.unwrap();
    let mut stored = cdn.tus_bytes();
    assert_eq!(stored.len() as u64, ciphertext_len(70_000));
    assert_eq!(pointer.cdn_number, Some(3));
    assert_eq!(
        pointer.attachment_identifier,
        Some(AttachmentIdentifier::CdnKey(CDN_KEY.into()))
    );
    assert_eq!(pointer.size, Some(70_000));
    assert_eq!(pointer.digest(), sha256(&stored));
    decrypt_in_place(pointer.key().try_into().unwrap(), &mut stored).unwrap();
    stored.truncate(70_000);
    assert!(stored == contents);
}

/// The upload form is asked for over the authenticated socket with the
/// ciphertext's length, `uploadLength` being the padded ciphertext's, as
/// Signal-Android asks (`AttachmentUploadJob`); a length past the server's
/// limit is its own error.
#[test]
fn upload_length_on_form() {
    let mut pool = LocalPool::new();
    let (service, transport) = push_service();
    let mut server = transport.accept_socket(&[]);
    let (mut ws, task) = pool
        .run_until(service.ws::<Identified>(
            "/v1/websocket/",
            "/v1/keepalive",
            &[],
            Some(credentials()),
            &mut rand::rng(),
            Rc::new(ManualClock::default()),
        ))
        .unwrap();
    pool.spawner().spawn_local(task.map(drop)).unwrap();

    let encryptor =
        AttachmentEncryptor::new(&KEY, IV, 1_000_000, WithIncrementalMac::Yes);
    let length = encryptor.ciphertext_len();
    assert_eq!(length, ciphertext_len(1_000_000));
    assert_eq!(length, 16 + (padded_len(1_000_000) / 16 + 1) * 16 + 32);
    let form = serde_json::json!({
        "cdn": 3,
        "key": CDN_KEY,
        "headers": { "Authorization": BEARER },
        "signedUploadLocation": TUS_LOCATION,
    });
    let (got, request) =
        pool.run_until(future::join(ws.get_upload_form(length), async {
            let request = sent_request(server.next_sent().await);
            server.respond(request.id(), 200, form.to_string().as_bytes());
            request
        }));
    assert_eq!(
        (request.verb(), request.path()),
        (
            "GET",
            &*format!("/v4/attachments/form/upload?uploadLength={length}")
        )
    );
    let got = got.unwrap();
    assert_eq!((got.cdn, &*got.key), (3, CDN_KEY));
    assert_eq!(got.signed_upload_location.as_str(), TUS_LOCATION);
    assert_eq!(got.headers["Authorization"], BEARER);

    let (refused, _) =
        pool.run_until(future::join(ws.get_upload_form(200 * MIB), async {
            let request = sent_request(server.next_sent().await);
            server.respond(request.id(), 413, b"");
        }));
    assert!(
        matches!(refused, Err(ServiceError::AttachmentTooLarge)),
        "{refused:?}"
    );
}

/// A download decrypts as the ciphertext arrives; a connection that breaks
/// is asked again with a `Range` from what arrived, and the plaintext comes
/// out whole, without its padding.
#[tokio::test]
async fn download_resumes_with_a_range_after_a_dropped_connection() {
    let plaintext = plaintext(300_000);
    let ciphertext = Bytes::from(in_memory(&plaintext));
    let length = ciphertext.len();
    let (service, transport) = push_service();
    transport.answer(
        Answer::chunks(
            200,
            vec![
                Ok(ciphertext.slice(..50_000)),
                Ok(ciphertext.slice(50_000..120_000)),
                Err(TransportErrorKind::Closed),
            ],
        )
        .with_header("content-length", &length.to_string()),
    );
    transport.answer(
        Answer::chunks(206, vec![Ok(ciphertext.slice(120_000..))]).with_header(
            "content-range",
            &format!("bytes 120000-{}/{length}", length - 1),
        ),
    );
    let decryptor = AttachmentDecryptor::new(
        &KEY,
        300_000,
        IntegrityCheck::EncryptedDigest(sha256(&ciphertext)),
        None,
    )
    .unwrap();
    let waits = Rc::new(Waits::default());
    let download =
        download_stream(&service, waits.clone(), 3, CDN_KEY, decryptor)
            .await
            .unwrap();
    let chunks: Vec<Bytes> = download.try_collect().await.unwrap();
    assert!(chunks.concat() == plaintext);

    let seen = transport.take_seen();
    let [first, again] = &seen[..] else {
        panic!("{} requests", seen.len());
    };
    let url = format!("https://cdn3.test/attachments/{CDN_KEY}");
    assert_eq!((&first.url, header(first, "range")), (&url, None));
    assert_eq!(
        (&again.url, header(again, "range")),
        (&url, Some("bytes=120000-"))
    );
    assert_eq!(again.endpoint, EndpointKind::Cdn(3));
    assert_eq!(waits.take(), secs([]), "the break came after progress");
}

/// A CDN that answers a range with the whole object again: what the
/// decryptor had is skipped, not decrypted twice.
#[tokio::test]
async fn a_whole_answer_to_a_resumed_download_skips_what_arrived() {
    let plaintext = plaintext(100_000);
    let ciphertext = Bytes::from(in_memory(&plaintext));
    let (service, transport) = push_service();
    transport.answer(Answer::chunks(
        200,
        vec![
            Ok(ciphertext.slice(..30_000)),
            Err(TransportErrorKind::Timeout),
        ],
    ));
    transport.answer(Answer::chunks(200, vec![Ok(ciphertext.clone())]));
    let decryptor = AttachmentDecryptor::new(
        &KEY,
        100_000,
        IntegrityCheck::PlaintextHash(sha256(&plaintext)),
        None,
    )
    .unwrap();
    let waits = Rc::new(Waits::default());
    let download = download_stream(&service, waits, 3, CDN_KEY, decryptor)
        .await
        .unwrap();
    let chunks: Vec<Bytes> = download.try_collect().await.unwrap();
    assert!(chunks.concat() == plaintext);
}

/// A partial answer to the first request, which asks for no range, isn't the
/// whole object though it starts at 0 (a `206` with `bytes 0-<last>/*`): its
/// clean end asks for the rest with a `Range`, at once, since its body moved
/// the download.
#[tokio::test]
async fn a_partial_answer_from_the_start_is_not_the_whole_object() {
    let plaintext = plaintext(100_000);
    let ciphertext = Bytes::from(in_memory(&plaintext));
    let length = ciphertext.len();
    let (service, transport) = push_service();
    transport.answer(
        Answer::chunks(206, vec![Ok(ciphertext.slice(..40_000))])
            .with_header("content-range", "bytes 0-39999/*"),
    );
    transport.answer(
        Answer::chunks(206, vec![Ok(ciphertext.slice(40_000..))]).with_header(
            "content-range",
            &format!("bytes 40000-{}/{length}", length - 1),
        ),
    );
    let decryptor = AttachmentDecryptor::new(
        &KEY,
        100_000,
        IntegrityCheck::EncryptedDigest(sha256(&ciphertext)),
        None,
    )
    .unwrap();
    let waits = Rc::new(Waits::default());
    let download =
        download_stream(&service, waits.clone(), 3, CDN_KEY, decryptor)
            .await
            .unwrap();
    let chunks: Vec<Bytes> = download.try_collect().await.unwrap();
    assert!(chunks.concat() == plaintext);

    let seen = transport.take_seen();
    let [first, rest] = &seen[..] else {
        panic!("{} requests", seen.len());
    };
    assert_eq!(header(first, "range"), None);
    assert_eq!(header(rest, "range"), Some("bytes=40000-"));
    assert_eq!(waits.take(), secs([]));
}

/// A download whose chunk doesn't verify ends with its offset after the
/// chunks before it; one the CDN no longer has fails before any stream.
#[tokio::test]
async fn download_failures_end_the_stream() {
    let plaintext = plaintext(300_000);
    let ciphertext = in_memory(&plaintext);
    let chunk = calculate_chunk_size::<Sha256>(ciphertext.len());
    let incremental = IncrementalMac {
        mac: reference_incremental_mac(&ciphertext, chunk),
        chunk_size: chunk as u32,
    };
    let digest = IntegrityCheck::EncryptedDigest(sha256(&ciphertext));
    let mut corrupted = ciphertext.clone();
    corrupted[2 * chunk + 5] ^= 1;
    let waits = Rc::new(Waits::default());

    let (service, transport) = push_service();
    transport.answer(Answer::body(200, corrupted));
    let decryptor =
        AttachmentDecryptor::new(&KEY, 300_000, digest, Some(&incremental))
            .unwrap();
    let mut download =
        download_stream(&service, waits.clone(), 3, CDN_KEY, decryptor)
            .await
            .unwrap();
    match download.next().await {
        Some(Err(DownloadStreamError::Decrypt(
            AttachmentDecryptError::ChunkMacError { offset },
        ))) => assert_eq!(offset, 2 * chunk as u64 - 16),
        other => panic!("{other:?}"),
    }
    assert!(download.next().await.is_none());

    let (service, transport) = push_service();
    transport.answer(Answer::status(404));
    let decryptor =
        AttachmentDecryptor::new(&KEY, 300_000, digest, None).unwrap();
    match download_stream(&service, waits.clone(), 3, CDN_KEY, decryptor).await
    {
        Err(DownloadStreamError::Service(
            ServiceError::UnhandledResponseCode { status, .. },
        )) => assert_eq!(status, StatusCode::NOT_FOUND),
        other => panic!("{:?}", other.map(drop)),
    }
    assert_eq!(waits.take(), secs([]));
}

/// A download whose connection keeps breaking ends with the break: asked
/// again at once after the body moved it, then after 1, 2 and 3 s on its
/// clock for each try in a row that moved nothing, nothing going out before
/// a wait ends; the fourth such try ends the stream with its error.
#[test]
fn a_download_gives_up_after_three_stalled_resumes() {
    let mut pool = LocalPool::new();
    let plaintext = plaintext(300_000);
    let ciphertext = Bytes::from(in_memory(&plaintext));
    let (service, transport) = push_service();
    transport.answer(Answer::chunks(
        200,
        vec![
            Ok(ciphertext.slice(..1_000)),
            Err(TransportErrorKind::Closed),
        ],
    ));
    for _ in 0..4 {
        transport.answer(Answer::Fail(TransportErrorKind::Connect));
    }
    let digest = IntegrityCheck::EncryptedDigest(sha256(&ciphertext));
    let decryptor =
        AttachmentDecryptor::new(&KEY, 300_000, digest, None).unwrap();
    let clock = Rc::new(ManualClock::default());
    let download = pool
        .run_until(download_stream(
            &service,
            clock.clone(),
            3,
            CDN_KEY,
            decryptor,
        ))
        .unwrap();
    let items = pool
        .spawner()
        .spawn_local_with_handle(download.collect::<Vec<_>>())
        .unwrap();
    pool.run_until_stalled();
    assert_eq!(transport.take_seen().len(), 2, "the first, again at once");
    for wait in secs([1, 2, 3]) {
        clock.advance(wait - Duration::from_millis(1));
        pool.run_until_stalled();
        assert_eq!(transport.take_seen().len(), 0, "nothing before it ends");
        clock.advance(Duration::from_millis(1));
        pool.run_until_stalled();
        assert_eq!(transport.take_seen().len(), 1);
    }
    let mut items = pool.run_until(items);
    match items.pop() {
        Some(Err(DownloadStreamError::Service(ServiceError::Transport(
            error,
        )))) => assert_eq!(error.kind(), TransportErrorKind::Connect),
        other => panic!("{other:?}"),
    }
    let out: usize = items.into_iter().map(|item| item.unwrap().len()).sum();
    assert!(out < 1_000);
    assert_eq!(clock.asked(), secs([1, 2, 3]));
}

/// A download's first request whose connection breaks or never comes is
/// asked again as a later one is: after 1, 2 and 3 s on the clock for each
/// in a row, the fourth such failure being `download_stream`'s error.
#[tokio::test]
async fn a_downloads_first_request_is_asked_again() {
    let plaintext = plaintext(100_000);
    let ciphertext = Bytes::from(in_memory(&plaintext));
    let digest = IntegrityCheck::EncryptedDigest(sha256(&ciphertext));
    let decryptor =
        || AttachmentDecryptor::new(&KEY, 100_000, digest, None).unwrap();
    let waits = Rc::new(Waits::default());

    let (service, transport) = push_service();
    transport.answer(Answer::Fail(TransportErrorKind::Connect));
    transport.answer(Answer::Fail(TransportErrorKind::Timeout));
    transport.answer(Answer::body(200, ciphertext.clone()));
    let download =
        download_stream(&service, waits.clone(), 3, CDN_KEY, decryptor())
            .await
            .unwrap();
    let chunks: Vec<Bytes> = download.try_collect().await.unwrap();
    assert!(chunks.concat() == plaintext);
    let seen = transport.take_seen();
    assert_eq!(seen.len(), 3);
    assert!(seen.iter().all(|seen| header(seen, "range").is_none()));
    assert_eq!(waits.take(), secs([1, 2]));

    let (service, transport) = push_service();
    for _ in 0..4 {
        transport.answer(Answer::Fail(TransportErrorKind::Connect));
    }
    match download_stream(&service, waits.clone(), 3, CDN_KEY, decryptor())
        .await
    {
        Err(DownloadStreamError::Service(ServiceError::Transport(error))) => {
            assert_eq!(error.kind(), TransportErrorKind::Connect)
        },
        other => panic!("{:?}", other.map(drop)),
    }
    assert_eq!(transport.take_seen().len(), 4);
    assert_eq!(waits.take(), secs([1, 2, 3]));
}

/// A CDN that says the attachment is longer than its pointer's size allows
/// is refused before the body: in the first answer, as `download_stream`'s
/// error, and in a resumed one, which ends the stream.
#[tokio::test]
async fn download_refuses_an_object_longer_than_the_size_allows() {
    let plaintext = plaintext(100_000);
    let ciphertext = Bytes::from(in_memory(&plaintext));
    let length = ciphertext.len() as u64;
    let digest = IntegrityCheck::EncryptedDigest(sha256(&ciphertext));
    let decryptor =
        || AttachmentDecryptor::new(&KEY, 1_000, digest, None).unwrap();
    let limit = decryptor().ciphertext_limit();
    assert!(length > limit);

    let (service, transport) = push_service();
    transport.answer(
        Answer::body(200, ciphertext.clone())
            .with_header("content-length", &length.to_string()),
    );
    let waits = Rc::new(Waits::default());
    match download_stream(&service, waits.clone(), 3, CDN_KEY, decryptor())
        .await
    {
        Err(DownloadStreamError::Decrypt(error)) => assert_eq!(
            error,
            AttachmentDecryptError::CiphertextTooLong { limit, length }
        ),
        other => panic!("{:?}", other.map(drop)),
    }
    assert_eq!(transport.take_seen().len(), 1);

    let (service, transport) = push_service();
    transport.answer(Answer::chunks(
        200,
        vec![Ok(ciphertext.slice(..500)), Err(TransportErrorKind::Closed)],
    ));
    transport.answer(
        Answer::chunks(206, vec![Ok(ciphertext.slice(500..))]).with_header(
            "content-range",
            &format!("bytes 500-{}/{length}", length - 1),
        ),
    );
    let mut download =
        download_stream(&service, waits.clone(), 3, CDN_KEY, decryptor())
            .await
            .unwrap();
    let mut out = Vec::new();
    let end = loop {
        match download.next().await {
            Some(Ok(chunk)) => out.extend_from_slice(&chunk),
            Some(Err(error)) => break error,
            None => panic!("a refused download ended cleanly"),
        }
    };
    match end {
        DownloadStreamError::Decrypt(error) => assert_eq!(
            error,
            AttachmentDecryptError::CiphertextTooLong { limit, length }
        ),
        other => panic!("{other:?}"),
    }
    assert!(out == plaintext[..out.len()]);
    assert!(download.next().await.is_none());
    assert_eq!(transport.take_seen().len(), 2);
    assert_eq!(waits.take(), secs([]));
}
