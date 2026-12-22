//! The protos from Signal-Android 8.34.2 (`protobuf/update-protos.sh`): the
//! fields and records lss's earlier ones, from 8.17.3, lacked, each at the
//! number and wire type its `.proto` gives it.

mod common;

use common::wire::{self, Value};
use libsignal_service::{
    prelude::ProtobufMessage,
    proto::{
        account_record, contact_record, data_message, manifest_record,
        storage_record, sync_message, AccountRecord, AttachmentPointer,
        ContactRecord, FavoriteStickerRecord, GroupV2Record,
        HiddenStickerPackRecord, InstalledStickerPackRecord, OptionalBool,
        ProvisionMessage, StorageRecord,
    },
};

/// A voice note's waveform (21, bytes) and duration (22, a float).
#[test]
fn attachment_pointer_has_waveform_fields() {
    let pointer = AttachmentPointer {
        audio_waveform: Some(vec![0, 128, 255]),
        audio_duration_seconds: Some(2.5),
        ..Default::default()
    };
    let bytes = pointer.encode_to_vec();

    assert_eq!(
        wire::by_number(&bytes),
        [
            (21, Value::Bytes(&[0, 128, 255])),
            (22, Value::Fixed32(2.5f32.to_bits())),
        ]
    );
    assert_eq!(AttachmentPointer::decode(&bytes[..]).unwrap(), pointer);
}

/// The release notes chat's block time, the unread badge and the
/// notification settings.
#[test]
fn account_record_has_fields_52_to_60() {
    let record = AccountRecord {
        release_notes_chat_blocked_at: Some(1_790_000_000_000),
        unread_badge_type: account_record::UnreadBadgeType::UnreadChats.into(),
        include_muted_chats_in_badge: OptionalBool::Enabled.into(),
        reaction_notifications: OptionalBool::Disabled.into(),
        notify_for_calls_if_muted: OptionalBool::Enabled.into(),
        notify_for_mentions_if_muted: OptionalBool::Disabled.into(),
        notify_for_replies_if_muted: OptionalBool::Enabled.into(),
        show_unread_reminders: OptionalBool::Disabled.into(),
        notify_when_contact_joins: OptionalBool::Enabled.into(),
        ..Default::default()
    };
    let bytes = record.encode_to_vec();

    assert_eq!(wire::numbers(&bytes), (52..=60).collect::<Vec<_>>());
    assert_eq!(wire::one(&bytes, 53), Value::Varint(2));
    assert_eq!(AccountRecord::decode(&bytes[..]).unwrap(), record);
}

/// A contact's and a group's block time and notification settings, and the
/// name a third party shared for a contact.
#[test]
fn contact_and_group_v2_records_gain_fields() {
    let contact = ContactRecord {
        blocked_at_timestamp: 1_790_000_000_000,
        notify_for_calls_if_muted: OptionalBool::Enabled.into(),
        show_unread_reminders: OptionalBool::Disabled.into(),
        shared_name: Some(contact_record::Name {
            given: "Given".into(),
            family: "Family".into(),
        }),
        ..Default::default()
    };
    let bytes = contact.encode_to_vec();
    assert_eq!(wire::numbers(&bytes), [27, 28, 29, 30]);
    assert_eq!(wire::numbers(wire::one(&bytes, 30).bytes()), [1, 2]);
    assert_eq!(ContactRecord::decode(&bytes[..]).unwrap(), contact);

    let group = GroupV2Record {
        blocked_at_timestamp: 1_790_000_000_000,
        notify_for_calls_if_muted: OptionalBool::Enabled.into(),
        notify_for_mentions_if_muted: OptionalBool::Disabled.into(),
        notify_for_replies_if_muted: OptionalBool::Enabled.into(),
        show_unread_reminders: OptionalBool::Disabled.into(),
        ..Default::default()
    };
    let bytes = group.encode_to_vec();
    assert_eq!(wire::numbers(&bytes), (13..=17).collect::<Vec<_>>());
    assert_eq!(GroupV2Record::decode(&bytes[..]).unwrap(), group);
}

/// The storage service's sticker records, which a manifest names by kind.
#[test]
fn storage_records_hold_sticker_packs() {
    use manifest_record::identifier::Type;
    use storage_record::Record;

    let records = [
        (
            Record::InstalledStickerPack(InstalledStickerPackRecord {
                pack_id: vec![0x11; 16],
                pack_key: vec![0x22; 32],
                position: 3,
                deleted_at_timestamp: 0,
            }),
            6,
            Type::StickerPack,
        ),
        (
            Record::HiddenStickerPack(HiddenStickerPackRecord {
                pack_id: vec![0x11; 16],
                pack_key: vec![0x22; 32],
                unhidden_at_timestamp: 0,
            }),
            10,
            Type::HiddenStickerPack,
        ),
        (
            Record::FavoriteSticker(FavoriteStickerRecord {
                pack_id: vec![0x11; 16],
                pack_key: vec![0x22; 32],
                sticker_id: 4,
                favorited_at_timestamp: 1_790_000_000_000,
                deleted_at_timestamp: 0,
            }),
            11,
            Type::FavoriteSticker,
        ),
    ];
    for (record, number, kind) in records {
        let storage = StorageRecord {
            record: Some(record),
        };
        let bytes = storage.encode_to_vec();
        assert_eq!(wire::numbers(&bytes), [number]);
        assert_eq!(kind as u32, number);
        assert_eq!(StorageRecord::decode(&bytes[..]).unwrap(), storage);
    }
}

/// A shared contact's ACI, nickname and note, and the blocked list's
/// entries with the times they were blocked.
#[test]
fn shared_contact_and_blocked_list_gain_fields() {
    let contact = data_message::Contact {
        aci_binary: Some(vec![0x33; 16]),
        nickname: Some(data_message::contact::SignalNickname {
            given: Some("Given".into()),
            family: Some("Family".into()),
        }),
        note: Some("Note".into()),
        ..Default::default()
    };
    let bytes = contact.encode_to_vec();
    assert_eq!(wire::numbers(&bytes), [8, 9, 10]);
    assert_eq!(wire::numbers(wire::one(&bytes, 9).bytes()), [1, 2]);
    assert_eq!(data_message::Contact::decode(&bytes[..]).unwrap(), contact);

    let blocked = sync_message::Blocked {
        blocked_e164s: vec![sync_message::blocked::BlockedE164 {
            e164: Some("+12015550100".into()),
            timestamp: Some(1_790_000_000_000),
        }],
        blocked_acis: vec![sync_message::blocked::BlockedAci {
            aci_binary: Some(vec![0x33; 16]),
            timestamp: Some(1_790_000_000_000),
        }],
        blocked_groups: vec![sync_message::blocked::BlockedGroup {
            group_id: Some(vec![0x44; 32]),
            timestamp: Some(1_790_000_000_000),
        }],
        ..Default::default()
    };
    let bytes = blocked.encode_to_vec();
    assert_eq!(wire::numbers(&bytes), [5, 6, 7]);
    for number in 5..=7 {
        assert_eq!(wire::numbers(wire::one(&bytes, number).bytes()), [1, 2]);
    }
    assert_eq!(sync_message::Blocked::decode(&bytes[..]).unwrap(), blocked);
}

/// SF2's field 19 is Signal-Android's own now.
#[test]
fn provision_message_keeps_auth_credential_salt() {
    let message = ProvisionMessage {
        auth_credential_salt: Some(vec![0x88; 16]),
        ..Default::default()
    };
    let bytes = message.encode_to_vec();

    assert_eq!(wire::fields(&bytes), [(19, Value::Bytes(&[0x88; 16]))]);
}
