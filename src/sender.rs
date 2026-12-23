use std::{collections::HashSet, time::Duration};

use bytes::Bytes;
use libsignal_core::{curve::CurveError, InvalidDeviceId};
use libsignal_protocol::{
    process_prekey_bundle, Aci, DeviceId, IdentityKey, IdentityKeyPair, Pni,
    ProtocolStore, SenderCertificate, SenderKeyStore, ServiceId,
    SessionNotFound, SignalProtocolError,
};
use rand::{rng, CryptoRng, Rng};
use tracing::{debug, error, info, trace};
use tracing_futures::Instrument;
use uuid::Uuid;
use zkgroup::GROUP_IDENTIFIER_LEN;

use crate::{
    attachment_cipher::ciphertext_len,
    attachment_stream::{
        upload_stream, PlaintextLengthMismatch, UploadSession,
        UploadStreamError, WithIncrementalMac,
    },
    cipher::{get_preferred_protocol_address, ServiceCipher},
    content::ContentBody,
    proto::{
        attachment_pointer::{
            AttachmentIdentifier, Flags as AttachmentPointerFlags,
        },
        sync_message::{
            self, message_request_response, MessageRequestResponse,
        },
        AddressableMessage, AttachmentPointer, ConversationIdentifier,
        PniSignatureMessage, SyncMessage,
    },
    push_service::*,
    service_address::ServiceIdExt,
    session_store::{has_usable_session, SessionStoreExt},
    timestamp::epoch_millis,
    unidentified_access::UnidentifiedAccess,
    utils::{serde_device_id, serde_service_id},
    websocket::{self, SignalWebSocket},
};

pub use crate::proto::ContactDetails;

#[derive(serde::Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct OutgoingPushMessage {
    pub r#type: u32,
    #[serde(with = "serde_device_id")]
    pub destination_device_id: DeviceId,
    pub destination_registration_id: u32,
    pub content: String,
}

#[derive(serde::Serialize, Debug)]
pub struct OutgoingPushMessages {
    #[serde(with = "serde_service_id")]
    pub destination: ServiceId,
    pub timestamp: u64,
    pub messages: Vec<OutgoingPushMessage>,
    pub online: bool,
    /// Whether the server pushes at once, at high priority, to those of the
    /// destination's devices that aren't connected; for a message that isn't
    /// urgent it only schedules a background notification. It takes a body
    /// without this field as urgent.
    pub urgent: bool,
}

#[derive(serde::Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SendMessageResponse {
    pub needs_sync: bool,
}

pub type SendMessageResult = Result<SentMessage, MessageSenderError>;

#[derive(Debug, Clone)]
pub struct SentMessage {
    pub recipient: ServiceId,
    pub used_identity_key: IdentityKey,
    pub unidentified: bool,
    pub needs_sync: bool,
}

/// Attachment specification to be used for uploading.
///
/// Loose equivalent of Java's `SignalServiceAttachmentStream`.
#[derive(Debug, Default)]
pub struct AttachmentSpec {
    pub content_type: String,
    pub length: usize,
    pub file_name: Option<String>,
    pub preview: Option<Vec<u8>>,
    pub voice_note: Option<bool>,
    pub borderless: Option<bool>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub caption: Option<String>,
    pub blur_hash: Option<String>,
}

#[derive(Clone)]
pub struct MessageSender<S> {
    identified_ws: SignalWebSocket<websocket::Identified>,
    unidentified_ws: SignalWebSocket<websocket::Unidentified>,
    service: PushService,
    cipher: ServiceCipher<S>,
    protocol_store: S,
    local_aci: Aci,
    local_pni: Pni,
    aci_identity: IdentityKeyPair,
    pni_identity: Option<IdentityKeyPair>,
    device_id: DeviceId,
}

#[derive(thiserror::Error, Debug)]
pub enum AttachmentUploadError {
    #[error("{0}")]
    ServiceError(#[from] ServiceError),
    /// The plaintext uploaded isn't as long as its encryptor was made for.
    #[error(transparent)]
    PlaintextLength(PlaintextLengthMismatch),
}

#[derive(thiserror::Error, Debug)]
pub enum MessageSenderError {
    #[error("service error: {0}")]
    ServiceError(#[from] ServiceError),

    #[error("protocol error: {0}")]
    ProtocolError(#[from] SignalProtocolError),

    #[error("invalid private key: {0}")]
    InvalidPrivateKey(#[from] CurveError),

    #[error("invalid device ID: {0}")]
    InvalidDeviceId(#[from] InvalidDeviceId),

    #[error("Failed to upload attachment {0}")]
    AttachmentUploadError(#[from] AttachmentUploadError),

    #[error("primary device can't send sync message {0:?}")]
    SendSyncMessageError(sync_message::request::Type),

    #[error("Untrusted identity key with {address:?}")]
    UntrustedIdentity { address: ServiceId },

    #[error("Exceeded maximum number of retries")]
    MaximumRetriesLimitExceeded,

    #[error("Proof of type {options:?} required using token {token}")]
    ProofRequired {
        token: String,
        options: Vec<String>,
        /// See [`ProofRequired::retry_after`].
        retry_after: Option<Duration>,
    },

    #[error("Recipient not found: {service_id:?}")]
    NotFound { service_id: ServiceId },

    #[error("no messages were encrypted: this should not really happen and most likely implies a logic error")]
    NoMessagesToSend,
}

pub type GroupV2Id = [u8; GROUP_IDENTIFIER_LEN];

#[derive(Debug)]
pub enum ThreadIdentifier {
    Aci(Uuid),
    Group(GroupV2Id),
}

#[derive(Debug)]
pub struct EncryptedMessages {
    messages: Vec<OutgoingPushMessage>,
    used_identity_key: IdentityKey,
}

/// The sync transcript of a message we sent at `timestamp`: the
/// `SyncMessage.Sent` from which our other devices file it as sent.
///
/// `destination` is the 1:1 conversation's (`None` for a group), and
/// `delivered` lists each recipient the message reached. Only a `DataMessage`
/// or an `EditMessage` has a transcript; other content gives `None`. The
/// sync message's padding comes from `csprng`.
///
/// `expiration_start` is when the message first reached a recipient (for
/// Note to Self, when the transcript is sent), in milliseconds since the
/// epoch; our devices start a disappearing message's timer from it. It is
/// not `timestamp`, which names the message and is fixed when it is
/// composed, however late it goes out. As Android does, it goes only with a
/// `DataMessage` whose timer runs (an edit keeps the timer of the message it
/// edits).
///
/// As Desktop and Android do, a recipient's identity key goes with it only
/// when the message went to its PNI: our devices learn the PNI's key from it.
///
/// It needs no [`MessageSender`], so a caller can make it with a store that
/// is not `Sync`.
pub fn sent_transcript<'a, R: Rng + CryptoRng>(
    destination: Option<&ServiceId>,
    content_body: ContentBody,
    timestamp: u64,
    expiration_start: u64,
    delivered: impl IntoIterator<Item = &'a SentMessage>,
    csprng: &mut R,
) -> Option<ContentBody> {
    use sync_message::sent::UnidentifiedDeliveryStatus;
    let (message, edit_message) = match content_body {
        ContentBody::DataMessage(m) => (Some(m), None),
        ContentBody::EditMessage(m) => (None, Some(m)),
        content_body => {
            tracing::trace!(?content_body, "not syncing to self");
            return None;
        },
    };
    let unidentified_status: Vec<UnidentifiedDeliveryStatus> = delivered
        .into_iter()
        .map(|sent| {
            let SentMessage {
                recipient,
                unidentified,
                used_identity_key,
                ..
            } = sent;
            UnidentifiedDeliveryStatus {
                destination_service_id: Some(recipient.service_id_string()),
                destination_service_id_binary: Some(
                    recipient.service_id_binary(),
                ),
                unidentified: Some(*unidentified),
                destination_pni_identity_key: matches!(
                    recipient,
                    ServiceId::Pni(_)
                )
                .then(|| used_identity_key.serialize().into()),
            }
        })
        .collect();
    Some(ContentBody::SynchronizeMessage(SyncMessage {
        content: Some(sync_message::Content::Sent(sync_message::Sent {
            destination_service_id: destination
                .map(ServiceId::service_id_string),
            destination_service_id_binary: destination
                .map(ServiceId::service_id_binary),
            destination_e164: None,
            expiration_start_timestamp: message
                .as_ref()
                .and_then(|m| m.expire_timer)
                .is_some_and(|timer| timer > 0)
                .then_some(expiration_start),
            message,
            edit_message,
            timestamp: Some(timestamp),
            unidentified_status,
            ..Default::default()
        })),
        ..SyncMessage::with_padding(csprng)
    }))
}

/// The PNI signature for a message to a contact who knows us by our PNI
/// (`local_pni`): our PNI identity's signature over our ACI identity key,
/// which tells the recipient that the two are one account.
///
/// It needs no [`MessageSender`], so a caller can make it with a store that
/// is not `Sync`.
pub fn pni_signature<R: Rng + CryptoRng>(
    pni_identity: &IdentityKeyPair,
    aci_identity: &IdentityKey,
    local_pni: Pni,
    csprng: &mut R,
) -> Result<PniSignatureMessage, SignalProtocolError> {
    let signature =
        pni_identity.sign_alternate_identity(aci_identity, csprng)?;
    Ok(PniSignatureMessage {
        // The UUID alone: Signal-Desktop reads no other form.
        pni: Some(Uuid::from(local_pni).as_bytes().to_vec()),
        signature: Some(signature.into()),
    })
}

/// The read sync: which messages we read, each by its sender and the
/// timestamp it was sent at, for our other devices to mark read.
///
/// Like the other sync builders here, it needs no [`MessageSender`]: the
/// padding comes from `csprng`. They name ACIs, service ids and groups by
/// their binary form alone, as Signal-Android does.
pub fn read_sync<R: Rng + CryptoRng>(
    read: impl IntoIterator<Item = (Aci, u64)>,
    csprng: &mut R,
) -> SyncMessage {
    SyncMessage {
        read: read
            .into_iter()
            .map(|(sender, timestamp)| sync_message::Read {
                timestamp: Some(timestamp),
                sender_aci_binary: Some(sender.service_id_binary()),
                ..Default::default()
            })
            .collect(),
        ..SyncMessage::with_padding(csprng)
    }
}

/// The viewed sync: which voice notes, videos and stories we viewed, as
/// [`read_sync`] names them.
pub fn viewed_sync<R: Rng + CryptoRng>(
    viewed: impl IntoIterator<Item = (Aci, u64)>,
    csprng: &mut R,
) -> SyncMessage {
    SyncMessage {
        viewed: viewed
            .into_iter()
            .map(|(sender, timestamp)| sync_message::Viewed {
                timestamp: Some(timestamp),
                sender_aci_binary: Some(sender.service_id_binary()),
                ..Default::default()
            })
            .collect(),
        ..SyncMessage::with_padding(csprng)
    }
}

/// The sync of a view-once message we opened, which our other devices then
/// delete.
pub fn view_once_open_sync<R: Rng + CryptoRng>(
    sender: Aci,
    timestamp: u64,
    csprng: &mut R,
) -> SyncMessage {
    SyncMessage {
        content: Some(sync_message::Content::ViewOnceOpen(
            sync_message::ViewOnceOpen {
                timestamp: Some(timestamp),
                sender_aci_binary: Some(sender.service_id_binary()),
                ..Default::default()
            },
        )),
        ..SyncMessage::with_padding(csprng)
    }
}

/// The delete-for-me sync of `messages` in `conversation`.
///
/// Both official clients put at most 500 messages in one sync and send more
/// as several syncs: a sync must fit the server's 96 KiB message limit.
pub fn delete_messages_sync<R: Rng + CryptoRng>(
    conversation: ConversationIdentifier,
    messages: impl IntoIterator<Item = AddressableMessage>,
    csprng: &mut R,
) -> SyncMessage {
    delete_for_me_sync(
        sync_message::DeleteForMe {
            message_deletes: vec![
                sync_message::delete_for_me::MessageDeletes {
                    conversation: Some(conversation),
                    messages: messages.into_iter().collect(),
                },
            ],
            ..Default::default()
        },
        csprng,
    )
}

/// The delete-for-me sync of `conversation`'s messages.
///
/// `most_recent` and `most_recent_non_expiring` are the conversation's few
/// newest messages (both official clients send their 5 newest by arrival),
/// never its whole history. Our other devices delete the messages up to the
/// newest of `most_recent` they hold, or, holding none, the newest of
/// `most_recent_non_expiring`, which their timers can't have deleted. With
/// `is_full_delete` they then delete the conversation too, once nothing
/// addressable is left in it; without it they only clear it, as
/// Signal-Android's trims do.
///
/// With no `most_recent`, our devices would find nothing to delete up to, so
/// the sync is a `LocalOnlyConversationDelete` instead, whatever
/// `is_full_delete` says, as both official clients send it: our other
/// devices delete the conversation if it holds only messages that can't be
/// addressed, such as safety-number changes.
pub fn delete_conversation_sync<R: Rng + CryptoRng>(
    conversation: ConversationIdentifier,
    most_recent: impl IntoIterator<Item = AddressableMessage>,
    most_recent_non_expiring: impl IntoIterator<Item = AddressableMessage>,
    is_full_delete: bool,
    csprng: &mut R,
) -> SyncMessage {
    use sync_message::delete_for_me::{
        ConversationDelete, LocalOnlyConversationDelete,
    };
    let most_recent_messages: Vec<_> = most_recent.into_iter().collect();
    let delete_for_me = if most_recent_messages.is_empty() {
        sync_message::DeleteForMe {
            local_only_conversation_deletes: vec![
                LocalOnlyConversationDelete {
                    conversation: Some(conversation),
                },
            ],
            ..Default::default()
        }
    } else {
        sync_message::DeleteForMe {
            conversation_deletes: vec![ConversationDelete {
                conversation: Some(conversation),
                most_recent_messages,
                is_full_delete: Some(is_full_delete),
                most_recent_non_expiring_messages: most_recent_non_expiring
                    .into_iter()
                    .collect(),
            }],
            ..Default::default()
        }
    };
    delete_for_me_sync(delete_for_me, csprng)
}

fn delete_for_me_sync<R: Rng + CryptoRng>(
    delete_for_me: sync_message::DeleteForMe,
    csprng: &mut R,
) -> SyncMessage {
    SyncMessage {
        content: Some(sync_message::Content::DeleteForMe(delete_for_me)),
        ..SyncMessage::with_padding(csprng)
    }
}

/// A request to our primary device to send us our keys, contacts, blocked
/// list or configuration. Only a linked device sends one.
pub fn sync_request<R: Rng + CryptoRng>(
    request_type: sync_message::request::Type,
    csprng: &mut R,
) -> SyncMessage {
    SyncMessage {
        content: Some(sync_message::Content::Request(sync_message::Request {
            r#type: Some(request_type.into()),
        })),
        ..SyncMessage::with_padding(csprng)
    }
}

/// Asks our other devices to fetch the latest of something, such as the
/// storage manifest after we wrote to it.
pub fn fetch_latest_sync<R: Rng + CryptoRng>(
    fetch_type: sync_message::fetch_latest::Type,
    csprng: &mut R,
) -> SyncMessage {
    SyncMessage {
        content: Some(sync_message::Content::FetchLatest(
            sync_message::FetchLatest {
                r#type: Some(fetch_type.into()),
            },
        )),
        ..SyncMessage::with_padding(csprng)
    }
}

impl<S> MessageSender<S>
where
    S: ProtocolStore + SenderKeyStore + SessionStoreExt + Sync + Clone,
{
    /// The sender reads the time from `cipher`'s clock.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        identified_ws: SignalWebSocket<websocket::Identified>,
        unidentified_ws: SignalWebSocket<websocket::Unidentified>,
        service: PushService,
        cipher: ServiceCipher<S>,
        protocol_store: S,
        local_aci: impl Into<Aci>,
        local_pni: impl Into<Pni>,
        aci_identity: IdentityKeyPair,
        pni_identity: Option<IdentityKeyPair>,
        device_id: DeviceId,
    ) -> Self {
        MessageSender {
            service,
            identified_ws,
            unidentified_ws,
            cipher,
            protocol_store,
            local_aci: local_aci.into(),
            local_pni: local_pni.into(),
            aci_identity,
            pni_identity,
            device_id,
        }
    }

    /// Encrypts and uploads an attachment held in memory, as
    /// [`upload_stream`] does, in 64 KiB pieces of it, its waits between
    /// resumes on the cipher's clock.
    #[tracing::instrument(skip_all, fields(size = contents.len()))]
    pub async fn upload_attachment<R: Rng + CryptoRng>(
        &mut self,
        spec: AttachmentSpec,
        contents: Vec<u8>,
        csprng: &mut R,
    ) -> Result<AttachmentPointer, AttachmentUploadError> {
        let len = contents.len();
        let mut key = [0u8; 64];
        let mut iv = [0u8; 16];
        csprng.fill_bytes(&mut key);
        csprng.fill_bytes(&mut iv);

        let form = self
            .identified_ws
            .get_upload_form(ciphertext_len(len as u64))
            .instrument(tracing::trace_span!("requesting upload attributes"))
            .await?;
        let mut session = UploadSession::new(
            form,
            &key,
            iv,
            len as u64,
            WithIncrementalMac::No,
        )?;
        let attachment_digest = upload_stream(
            &self.service,
            &*self.cipher.clock,
            &mut session,
            &mut Bytes::from(contents),
            |_| {},
        )
        .await
        .map_err(|error| match error {
            UploadStreamError::Source(never) => match never {},
            UploadStreamError::PlaintextLength(error) => {
                AttachmentUploadError::PlaintextLength(error)
            },
            UploadStreamError::Service(error) => error.into(),
        })?;

        Ok(AttachmentPointer {
            content_type: Some(spec.content_type),
            key: Some(key.to_vec()),
            size: Some(len as u32),
            // thumbnail: Option<Vec<u8>>,
            digest: Some(attachment_digest.digest.to_vec()),
            file_name: spec.file_name,
            flags: Some(
                if spec.voice_note == Some(true) {
                    AttachmentPointerFlags::VoiceMessage as u32
                } else {
                    0
                } | if spec.borderless == Some(true) {
                    AttachmentPointerFlags::Borderless as u32
                } else {
                    0
                },
            ),
            width: spec.width,
            height: spec.height,
            caption: spec.caption,
            blur_hash: spec.blur_hash,
            upload_timestamp: Some(epoch_millis(&*self.cipher.clock)),
            cdn_number: Some(session.cdn()),
            attachment_identifier: Some(AttachmentIdentifier::CdnKey(
                session.cdn_key().to_owned(),
            )),
            ..Default::default()
        })
    }

    /// Upload contact details to the CDN
    ///
    /// Returns attachment ID and the attachment digest
    #[tracing::instrument(skip(self, contacts))]
    async fn upload_contact_details<Contacts>(
        &mut self,
        contacts: Contacts,
    ) -> Result<AttachmentPointer, AttachmentUploadError>
    where
        Contacts: IntoIterator<Item = ContactDetails>,
    {
        use prost::Message;
        let mut out = Vec::new();
        for contact in contacts {
            contact
                .encode_length_delimited(&mut out)
                .expect("infallible encoding");
            // XXX add avatar here
        }

        let spec = AttachmentSpec {
            content_type: "application/octet-stream".into(),
            length: out.len(),
            file_name: None,
            preview: None,
            voice_note: None,
            borderless: None,
            width: None,
            height: None,
            caption: None,
            blur_hash: None,
        };
        self.upload_attachment(spec, out, &mut rng()).await
    }

    /// Return whether we have to prepare sync messages for other devices
    ///
    /// - If we are the main registered device, and there are established sub-device sessions (linked clients), return true
    /// - If we are a secondary linked device, return true
    async fn is_multi_device(&self) -> bool {
        if self.device_id == *DEFAULT_DEVICE_ID {
            self.protocol_store
                .get_sub_device_sessions(
                    &self.local_aci.into(),
                    self.cipher.clock.now(),
                )
                .await
                .is_ok_and(|s| !s.is_empty())
        } else {
            true
        }
    }

    /// Send a message `content` to a single `recipient`.
    ///
    /// `urgent` is the message's own (see [`OutgoingPushMessages::urgent`]).
    /// Its sync transcript, which is all a Note to Self sends, never is, as
    /// Signal-Desktop sends it.
    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(
        skip(self, unidentified_access, message),
        fields(unidentified_access = unidentified_access.is_some(), recipient = recipient.service_id_string()),
    )]
    pub async fn send_message(
        &mut self,
        recipient: &ServiceId,
        mut unidentified_access: Option<&UnidentifiedAccess>,
        message: impl Into<ContentBody>,
        timestamp: u64,
        include_pni_signature: bool,
        online: bool,
        urgent: bool,
    ) -> SendMessageResult {
        let content_body = message.into();
        let message_to_self = recipient == &self.local_aci;
        let sync_message =
            matches!(content_body, ContentBody::SynchronizeMessage(..));
        let is_multi_device = self.is_multi_device().await;

        // only send a sync message when sending to self and skip the rest of the process
        if message_to_self && is_multi_device && !sync_message {
            debug!("sending note to self");
            if let Some(sync_message) = sent_transcript(
                Some(recipient),
                content_body,
                timestamp,
                epoch_millis(&*self.cipher.clock),
                [],
                &mut rng(),
            ) {
                return self
                    .try_send_message(
                        *recipient,
                        None,
                        &sync_message,
                        timestamp,
                        include_pni_signature,
                        online,
                        false,
                    )
                    .await;
            } else {
                error!("could not create sync message from message to self");
                return SendMessageResult::Err(
                    MessageSenderError::NoMessagesToSend,
                );
            }
        }

        // sync messages are never sent as unidentified (reasons unclear), see: https://github.com/signalapp/Signal-Android/blob/main/libsignal-service/src/main/java/org/whispersystems/signalservice/api/SignalServiceMessageSender.java#L779
        if sync_message {
            unidentified_access.take();
        }

        // try to send the original message to all the recipient's devices
        let result = self
            .try_send_message(
                *recipient,
                unidentified_access,
                &content_body,
                timestamp,
                include_pni_signature,
                online,
                urgent,
            )
            .await;

        let needs_sync = match &result {
            Ok(SentMessage { needs_sync, .. }) => *needs_sync,
            _ => false,
        };

        if needs_sync || is_multi_device {
            let sync_body = if sync_message {
                Some(content_body)
            } else {
                // Only some ContentBody types are syncable to self,
                // not getting a content body to sync is not an error.
                sent_transcript(
                    Some(recipient),
                    content_body,
                    timestamp,
                    epoch_millis(&*self.cipher.clock),
                    result.as_ref().ok(),
                    &mut rng(),
                )
            };
            if let Some(body) = sync_body {
                debug!("sending multi-device sync message");
                self.try_send_message(
                    self.local_aci.into(),
                    None,
                    &body,
                    timestamp,
                    false,
                    false,
                    sync_message && urgent,
                )
                .await?;
            }
        }

        result
    }

    /// Send a message to the recipients in a group.
    ///
    /// Recipients are a list of tuples, each containing:
    /// - The recipient's address
    /// - The recipient's unidentified access
    /// - Whether the recipient requires a PNI signature
    ///
    /// `urgent` is the message's own, not its transcript's, as for
    /// [`send_message`](Self::send_message).
    #[tracing::instrument(
        skip(self, recipients, message),
        fields(recipients = recipients.as_ref().len()),
    )]
    pub async fn send_message_to_group(
        &mut self,
        recipients: impl AsRef<[(ServiceId, Option<UnidentifiedAccess>, bool)]>,
        message: impl Into<ContentBody>,
        timestamp: u64,
        online: bool,
        urgent: bool,
    ) -> Vec<SendMessageResult> {
        let content_body: ContentBody = message.into();
        let mut results = vec![];

        let mut needs_sync_in_results = false;

        for (recipient, unidentified_access, include_pni_signature) in
            recipients.as_ref()
        {
            let result = self
                .try_send_message(
                    *recipient,
                    unidentified_access.as_ref(),
                    &content_body,
                    timestamp,
                    *include_pni_signature,
                    online,
                    urgent,
                )
                .await;

            match result {
                Ok(SentMessage { needs_sync, .. }) if needs_sync => {
                    needs_sync_in_results = true;
                },
                _ => (),
            };

            results.push(result);
        }

        // we only need to send a synchronization message once
        if needs_sync_in_results || self.is_multi_device().await {
            if let Some(sync_message) = sent_transcript(
                None,
                content_body.clone(),
                timestamp,
                epoch_millis(&*self.cipher.clock),
                results.iter().filter_map(|result| result.as_ref().ok()),
                &mut rng(),
            ) {
                // Note: the result of sending a sync message is not included in results
                // See Signal Android `SignalServiceMessageSender.java:2817`
                if let Err(error) = self
                    .try_send_message(
                        self.local_aci.into(),
                        None,
                        &sync_message,
                        timestamp,
                        false, // XXX: maybe the sync device does want a PNI signature?
                        false,
                        false,
                    )
                    .await
                {
                    error!(%error, "failed to send a synchronization message");
                }
            } else {
                error!("could not create sync message from a group message")
            }
        }

        results
    }

    /// Send a sender-key retry receipt
    ///
    /// The receipt goes out as a regular encrypted (or sealed-sender encrypted,
    /// when `unidentified_access` is supplied) `Content`, so it rides the same
    /// fan-out, session repair, and retry machinery as any other message.
    ///
    /// Divergences from the official clients:
    /// - Official clients deliver retry receipts as unencrypted `PlaintextContent`;
    ///   receiving clients accept the DEM inside an encrypted `Content` too.
    /// - Under sealed sender they use `ContentHint::Implicit` and attach the
    ///   group id; our sealed path hardcodes `ContentHint::Default` without a
    ///   group id (see `sealed_sender_encrypt`).  Harmless in practice: the
    ///   receipt's original sender finds its send-log entry by timestamp.
    #[tracing::instrument(
        skip(self, unidentified_access),
        fields(recipient = recipient.service_id_string(), unidentified_send = unidentified_access.is_some(), failed_timestamp),
    )]
    pub async fn send_sender_key_decryption_error_message(
        &mut self,
        recipient: &ServiceId,
        unidentified_access: Option<&UnidentifiedAccess>,
        failed_timestamp: u64,
        failed_device: DeviceId,
    ) -> Result<(), MessageSenderError> {
        info!("sending retry receipt/decryption error");

        // The absent `ratchet_key` marks this as a sender-key failure.
        // This function assumes the 1:1 session is intact, and hence tries to
        // transmit the DME through the 1:1 encrypted (sealed, if available) channel.
        //
        // A DME for a 1:1 decrypt failure carries `ratchet_key`
        // and must be deliverable *without* depending on the session under
        // repair; upstream sends those as unencrypted `PlaintextContent`
        // (or sealed USMC) envelopes.  Implement that case as a sibling
        // function producing plaintext envelopes over this same fan-out.
        let content_body = ContentBody::DecryptionErrorMessage(
            crate::proto::DecryptionErrorMessage {
                ratchet_key: None,
                timestamp: Some(failed_timestamp),
                device_id: Some(failed_device.into()),
            },
        );

        self.try_send_message(
            *recipient,
            unidentified_access,
            &content_body,
            epoch_millis(&*self.cipher.clock),
            false,
            false,
            false,
        )
        .await?;

        Ok(())
    }

    /// Send a message (`content`) to an address (`recipient`).
    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(
        level = "trace",
        skip(self, unidentified_access, content_body, recipient),
        fields(unidentified_access = unidentified_access.is_some(), recipient = recipient.service_id_string()),
    )]
    async fn try_send_message(
        &mut self,
        recipient: ServiceId,
        mut unidentified_access: Option<&UnidentifiedAccess>,
        content_body: &ContentBody,
        timestamp: u64,
        include_pni_signature: bool,
        online: bool,
        urgent: bool,
    ) -> SendMessageResult {
        trace!("trying to send a message");

        use prost::Message;

        let mut content = content_body.clone().into_proto();
        if include_pni_signature {
            let pni_identity = self
                .pni_identity
                .as_ref()
                .expect("PNI key set when PNI signature requested");
            content.pni_signature_message = Some(pni_signature(
                pni_identity,
                self.aci_identity.identity_key(),
                self.local_pni,
                &mut rng(),
            )?);
        }

        let content_bytes = content.encode_to_vec();

        let mut rng = rng();

        for _ in 0..4u8 {
            let Some(EncryptedMessages {
                messages,
                used_identity_key,
            }) = self
                .create_encrypted_messages(
                    &recipient,
                    unidentified_access.map(|x| &x.certificate),
                    &content_bytes,
                )
                .await?
            else {
                // this can happen for example when a device is primary, without any secondaries
                // and we send a message to ourselves (which is only a SyncMessage { sent: ... })
                // addressed to self
                return Err(MessageSenderError::NoMessagesToSend);
            };

            let messages = OutgoingPushMessages {
                destination: recipient,
                timestamp,
                messages,
                online,
                urgent,
            };

            let send = if let Some(unidentified) = &unidentified_access {
                tracing::debug!("sending via unidentified");
                self.unidentified_ws
                    .send_messages_unidentified(messages, unidentified)
                    .await
            } else {
                tracing::debug!("sending identified");
                self.identified_ws.send_messages(messages).await
            };

            match send {
                Ok(SendMessageResponse { needs_sync }) => {
                    tracing::debug!("message sent!");
                    return Ok(SentMessage {
                        recipient,
                        used_identity_key,
                        unidentified: unidentified_access.is_some(),
                        needs_sync,
                    });
                },
                Err(ServiceError::Unauthorized)
                    if unidentified_access.is_some() =>
                {
                    tracing::trace!("unauthorized error using unidentified; retry over identified");
                    unidentified_access = None;
                },
                Err(ServiceError::MismatchedDevicesException(ref m)) => {
                    tracing::debug!("{:?}", m);
                    for extra_device_id in &m.extra_devices {
                        tracing::debug!(
                            "dropping session with device {}",
                            extra_device_id
                        );
                        self.protocol_store
                            .delete_service_addr_device_session(
                                &recipient
                                    .to_protocol_address(*extra_device_id)?,
                            )
                            .await?;
                    }

                    for missing_device_id in &m.missing_devices {
                        tracing::debug!(
                            "creating session with missing device {}",
                            missing_device_id
                        );
                        let remote_address = recipient
                            .to_protocol_address(*missing_device_id)?;
                        let pre_key = self
                            .identified_ws
                            .get_pre_key(&recipient, *missing_device_id)
                            .await?;

                        process_prekey_bundle(
                            &remote_address,
                            &self
                                .local_aci
                                .to_protocol_address(self.device_id)
                                .expect("valid device id"),
                            &mut self.protocol_store.clone(),
                            &mut self.protocol_store,
                            &pre_key,
                            self.cipher.clock.now(),
                            &mut rng,
                        )
                        .await
                        .map_err(|e| {
                            error!("failed to create session: {}", e);
                            MessageSenderError::UntrustedIdentity {
                                address: recipient,
                            }
                        })?;
                    }
                },
                Err(ServiceError::StaleDevices(ref m)) => {
                    tracing::debug!("{:?}", m);
                    for extra_device_id in &m.stale_devices {
                        tracing::debug!(
                            "dropping session with device {}",
                            extra_device_id
                        );
                        self.protocol_store
                            .delete_service_addr_device_session(
                                &recipient
                                    .to_protocol_address(*extra_device_id)?,
                            )
                            .await?;
                    }
                },
                Err(ServiceError::ProofRequiredError(ref p)) => {
                    tracing::debug!("{:?}", p);
                    return Err(MessageSenderError::ProofRequired {
                        token: p.token.clone(),
                        options: p.options.clone(),
                        retry_after: p.retry_after,
                    });
                },
                Err(ServiceError::UnregisteredRecipient) => {
                    tracing::debug!(?recipient, "recipient is not registered");
                    return Err(MessageSenderError::NotFound {
                        service_id: recipient,
                    });
                },
                Err(e) => {
                    tracing::debug!(
                        "Default error handler for ws.send_messages: {}",
                        e
                    );
                    return Err(MessageSenderError::ServiceError(e));
                },
            }
        }

        Err(MessageSenderError::MaximumRetriesLimitExceeded)
    }

    /// Upload contact details to the CDN and send a sync message
    #[tracing::instrument(
        skip(self, unidentified_access, contacts, recipient),
        fields(unidentified_access = unidentified_access.is_some(), recipient = recipient.service_id_string()),
    )]
    pub async fn send_contact_details<Contacts>(
        &mut self,
        recipient: &ServiceId,
        unidentified_access: Option<UnidentifiedAccess>,
        // XXX It may be interesting to use an intermediary type,
        //     instead of ContactDetails directly,
        //     because it allows us to add the avatar content.
        contacts: Contacts,
        online: bool,
        complete: bool,
    ) -> Result<(), MessageSenderError>
    where
        Contacts: IntoIterator<Item = ContactDetails>,
    {
        let ptr = self.upload_contact_details(contacts).await?;

        let msg = SyncMessage {
            content: Some(crate::proto::sync_message::Content::Contacts(
                sync_message::Contacts {
                    blob: Some(ptr),
                    complete: Some(complete),
                },
            )),
            ..SyncMessage::with_padding(&mut rng())
        };

        self.send_sync_message(msg, false).await?;

        Ok(())
    }

    /// Send `MessageRequestResponse` synchronization message with either a recipient ACI or a GroupV2 ID
    #[tracing::instrument(skip(self), fields(recipient = recipient.service_id_string()))]
    pub async fn send_message_request_response(
        &mut self,
        recipient: &ServiceId,
        thread: &ThreadIdentifier,
        action: message_request_response::Type,
    ) -> Result<(), MessageSenderError> {
        let message_request_response = match thread {
            ThreadIdentifier::Aci(aci) => {
                tracing::debug!(
                    "sending message request response {:?} for recipient {:?}",
                    action,
                    aci
                );
                MessageRequestResponse {
                    thread_aci: Some(aci.to_string()),
                    thread_aci_binary: Some(aci.into_bytes().to_vec()),
                    group_id: None,
                    r#type: Some(action.into()),
                }
            },
            ThreadIdentifier::Group(id) => {
                tracing::debug!(
                    "sending message request response {:?} for group {:?}",
                    action,
                    id
                );
                MessageRequestResponse {
                    thread_aci: None,
                    thread_aci_binary: None,
                    group_id: Some(id.to_vec()),
                    r#type: Some(action.into()),
                }
            },
        };

        let msg = SyncMessage {
            content: Some(
                crate::proto::sync_message::Content::MessageRequestResponse(
                    message_request_response,
                ),
            ),
            ..SyncMessage::with_padding(&mut rng())
        };

        let ts = epoch_millis(&*self.cipher.clock);
        self.send_message(recipient, None, msg, ts, false, false, false)
            .await?;

        Ok(())
    }

    /// Send a `SyncMessage` to own devices, if any.
    ///
    /// Signal-Desktop sends a read sync, a request for contacts or keys and an
    /// attachment backfill request as `urgent`, and no other kind.
    pub async fn send_sync_message(
        &mut self,
        sync: impl Into<SyncMessage>,
        urgent: bool,
    ) -> Result<(), MessageSenderError> {
        if self.is_multi_device().await {
            let content = sync.into().into();
            let timestamp = epoch_millis(&*self.cipher.clock);
            debug!(
                "sending multi-device sync message with content {content:?}"
            );
            self.try_send_message(
                self.local_aci.into(),
                None,
                &content,
                timestamp,
                false,
                false,
                urgent,
            )
            .await?;
        }
        Ok(())
    }

    /// Send a `SyncMessage` request message
    #[tracing::instrument(skip(self))]
    pub async fn send_sync_message_request(
        &mut self,
        recipient: &ServiceId,
        request_type: sync_message::request::Type,
    ) -> Result<(), MessageSenderError> {
        if self.device_id == *DEFAULT_DEVICE_ID {
            return Err(MessageSenderError::SendSyncMessageError(request_type));
        }

        // A new link waits for the contacts and the keys.
        let urgent = matches!(
            request_type,
            sync_message::request::Type::Contacts
                | sync_message::request::Type::Keys
        );
        let msg = sync_request(request_type, &mut rng());
        self.send_sync_message(msg, urgent).await?;

        Ok(())
    }

    // Equivalent with `getEncryptedMessages`
    #[tracing::instrument(
        level = "trace",
        skip(self, unidentified_access, content),
        fields(unidentified_access = unidentified_access.is_some(), recipient = recipient.service_id_string()),
    )]
    async fn create_encrypted_messages(
        &mut self,
        recipient: &ServiceId,
        unidentified_access: Option<&SenderCertificate>,
        content: &[u8],
    ) -> Result<Option<EncryptedMessages>, MessageSenderError> {
        let mut messages = vec![];

        let mut devices: HashSet<DeviceId> = self
            .protocol_store
            .get_sub_device_sessions(recipient, self.cipher.clock.now())
            .await?
            .into_iter()
            .collect();

        // always send to the primary device no matter what
        devices.insert(*DEFAULT_DEVICE_ID);

        // never try to send messages to the sender device
        match recipient {
            ServiceId::Aci(aci) => {
                if *aci == self.local_aci {
                    devices.remove(&self.device_id);
                }
            },
            ServiceId::Pni(pni) => {
                if *pni == self.local_pni {
                    devices.remove(&self.device_id);
                }
            },
        };

        for device_id in devices {
            trace!("sending message to device {}", device_id);
            // `create_encrypted_message` may fail with `SessionNotFound` if the session is corrupted;
            // see https://github.com/whisperfish/libsignal-client/commit/601454d20.
            // If this happens, delete the session and retry.
            for _attempt in 0..2 {
                match self
                    .create_encrypted_message(
                        recipient,
                        unidentified_access,
                        device_id,
                        content,
                    )
                    .await
                {
                    Ok(message) => {
                        messages.push(message);
                        break;
                    },
                    Err(MessageSenderError::ServiceError(
                        ServiceError::SignalProtocolError(
                            SignalProtocolError::SessionNotFound(
                                SessionNotFound {
                                    address: Some(addr),
                                    op,
                                },
                            ),
                        ),
                    )) => {
                        // SessionNotFound is returned on certain session corruption.
                        // Since delete_session *creates* a session if it doesn't exist,
                        // the NotFound error is an indicator of session corruption.
                        // Try to delete this session, if it gets succesfully deleted, retry.  Otherwise, fail.
                        tracing::warn!("Potential session corruption for {}, deleting session", addr);
                        match self.protocol_store.delete_session(&addr).await {
                            Ok(()) => continue,
                            Err(error) => {
                                tracing::warn!(%error, %addr, "failed to delete session");
                                return Err(
                                    SignalProtocolError::SessionNotFound(
                                        SessionNotFound::new(addr, op),
                                    )
                                    .into(),
                                );
                            },
                        }
                    },
                    Err(e) => return Err(e),
                }
            }
        }

        if messages.is_empty() {
            Ok(None)
        } else {
            Ok(Some(EncryptedMessages {
                messages,
                used_identity_key: self
                    .protocol_store
                    .get_identity(
                        &recipient.to_protocol_address(*DEFAULT_DEVICE_ID),
                    )
                    .await?
                    .ok_or(MessageSenderError::UntrustedIdentity {
                        address: *recipient,
                    })?,
            }))
        }
    }

    /// Equivalent to `getEncryptedMessage`
    ///
    /// When no session with the recipient exists, we need to create one.
    #[tracing::instrument(
        level = "trace",
        skip(self, unidentified_access, content),
        fields(unidentified_access = unidentified_access.is_some(), recipient = recipient.service_id_string()),
    )]
    pub(crate) async fn create_encrypted_message(
        &mut self,
        recipient: &ServiceId,
        unidentified_access: Option<&SenderCertificate>,
        device_id: DeviceId,
        content: &[u8],
    ) -> Result<OutgoingPushMessage, MessageSenderError> {
        let recipient_protocol_address =
            recipient.to_protocol_address(device_id);

        tracing::trace!(
            "encrypting message for {}",
            recipient_protocol_address
        );

        // establish a session with the recipient/device if necessary: one
        // the cipher encrypts on, as a record with only archived sessions or
        // a stale one has none, and building one archives what it replaces.
        // no need to establish a session with ourselves (and our own current device)
        let now = self.cipher.clock.now();
        if !self
            .protocol_store
            .load_session(&recipient_protocol_address)
            .await?
            .is_some_and(|record| has_usable_session(&record, now))
        {
            info!(
                "establishing new session with {}",
                recipient_protocol_address
            );
            let pre_keys = match self
                .identified_ws
                .get_pre_keys(recipient, device_id)
                .await
            {
                Ok(ok) => {
                    tracing::trace!("Get prekeys OK");
                    ok
                },
                Err(ServiceError::NotFoundError) => {
                    return Err(MessageSenderError::NotFound {
                        service_id: *recipient,
                    });
                },
                Err(e) => Err(e)?,
            };

            let mut rng = rng();

            for pre_key_bundle in pre_keys {
                if recipient == &self.local_aci
                    && self.device_id == pre_key_bundle.device_id()?
                {
                    trace!("not establishing a session with myself!");
                    continue;
                }

                let pre_key_address = get_preferred_protocol_address(
                    &self.protocol_store,
                    recipient,
                    pre_key_bundle.device_id()?,
                )
                .await?;

                process_prekey_bundle(
                    &pre_key_address,
                    &self
                        .local_aci
                        .to_protocol_address(self.device_id)
                        .expect("valid device id"),
                    &mut self.protocol_store.clone(),
                    &mut self.protocol_store,
                    &pre_key_bundle,
                    self.cipher.clock.now(),
                    &mut rng,
                )
                .await?;
            }
        }

        let message = self
            .cipher
            .encrypt(
                &recipient_protocol_address,
                unidentified_access,
                content,
                &mut rng(),
            )
            .instrument(tracing::trace_span!("encrypting message"))
            .await?;

        Ok(message)
    }
}
