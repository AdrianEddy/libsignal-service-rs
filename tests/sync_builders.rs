//! The sync-message builders, held to the field numbers of
//! `protobuf/SignalService.proto`: a `Content` whose `syncMessage` (2) holds
//! the sync and its padding (8), each message named by its author's binary
//! service id and its sent timestamp, each conversation by its peer's binary
//! service id or its group id.

mod common;

use common::wire::{self, Value};
use libsignal_service::{
    content::ContentBody,
    prelude::ProtobufMessage,
    proto::{
        sync_message::{fetch_latest, request},
        AddressableMessage, ConversationIdentifier, SyncMessage,
    },
    protocol::{Aci, Pni, ServiceId},
    sender::{
        delete_conversation_sync, delete_messages_sync, fetch_latest_sync,
        read_sync, sync_request, view_once_open_sync, viewed_sync,
    },
};
use rand::{rngs::StdRng, SeedableRng};

const ALICE: Aci = Aci::from_uuid_bytes([0x11; 16]);
const BOB: Aci = Aci::from_uuid_bytes([0x22; 16]);
const CAROL: Pni = Pni::from_uuid_bytes([0x33; 16]);
const GROUP: [u8; 32] = [0x44; 32];

fn csprng() -> StdRng {
    StdRng::seed_from_u64(7)
}

/// `sync` as a `Content` carries it, its padding checked: 1 to 512 bytes.
fn sync_bytes(sync: SyncMessage) -> Vec<u8> {
    let content = ContentBody::from(sync).into_proto().encode_to_vec();
    assert_eq!(wire::numbers(&content), [2]);
    let sync = wire::one(&content, 2).bytes();
    let padding = wire::one(sync, 8).bytes();
    assert!(
        (1..=512).contains(&padding.len()),
        "{} bytes",
        padding.len()
    );
    sync.to_vec()
}

/// The fields of a sync's bytes but its padding, by number.
fn without_padding(sync: &[u8]) -> Vec<(u32, Value<'_>)> {
    wire::by_number(sync)
        .into_iter()
        .filter(|&(number, _)| number != 8)
        .collect()
}

/// A `Read`, `Viewed` or `ViewOnceOpen`: its timestamp (2) and its sender's
/// ACI as 16 bytes (4), never as a string (3).
fn assert_names_message(entry: Value<'_>, sender: Aci, timestamp: u64) {
    assert_eq!(
        wire::by_number(entry.bytes()),
        [
            (2, Value::Varint(timestamp)),
            (4, Value::Bytes(&sender.service_id_binary())),
        ]
    );
}

/// An `AddressableMessage`: its sent timestamp (3) and its author's service
/// id binary (4).
fn assert_addresses(message: Value<'_>, author: ServiceId, sent: u64) {
    assert_eq!(
        wire::by_number(message.bytes()),
        [
            (3, Value::Varint(sent)),
            (4, Value::Bytes(&author.service_id_binary())),
        ]
    );
}

#[test]
fn read() {
    let sync =
        sync_bytes(read_sync([(ALICE, 1_000), (BOB, 2_000)], &mut csprng()));

    let fields = without_padding(&sync);
    assert_eq!(fields.len(), 2);
    for ((number, entry), (sender, timestamp)) in
        fields.into_iter().zip([(ALICE, 1_000), (BOB, 2_000)])
    {
        assert_eq!(number, 5);
        assert_names_message(entry, sender, timestamp);
    }
}

#[test]
fn viewed() {
    let sync =
        sync_bytes(viewed_sync([(ALICE, 1_000), (BOB, 2_000)], &mut csprng()));

    let fields = without_padding(&sync);
    assert_eq!(fields.len(), 2);
    for ((number, entry), (sender, timestamp)) in
        fields.into_iter().zip([(ALICE, 1_000), (BOB, 2_000)])
    {
        assert_eq!(number, 16);
        assert_names_message(entry, sender, timestamp);
    }
}

#[test]
fn view_once_open() {
    let sync = sync_bytes(view_once_open_sync(ALICE, 1_000, &mut csprng()));

    let [(11, open)] = without_padding(&sync)[..] else {
        panic!("one viewOnceOpen (11)");
    };
    assert_names_message(open, ALICE, 1_000);
}

/// A `MessageDeletes` (`DeleteForMe` 1) in a 1:1 conversation, of messages by
/// an ACI and by a PNI, and in a group.
#[test]
fn delete_for_me_message() {
    let cases = [
        (
            ConversationIdentifier::from_service_id(BOB.into()),
            4,
            BOB.service_id_binary(),
        ),
        (
            ConversationIdentifier::from_group_id(&GROUP),
            2,
            GROUP.to_vec(),
        ),
    ];
    for (conversation, kind, id) in cases {
        let sync = sync_bytes(delete_messages_sync(
            conversation,
            [
                AddressableMessage::new(ALICE.into(), 1_000),
                AddressableMessage::new(CAROL.into(), 2_000),
            ],
            &mut csprng(),
        ));

        let [(22, delete_for_me)] = without_padding(&sync)[..] else {
            panic!("one deleteForMe (22)");
        };
        let [(1, deletes)] = wire::by_number(delete_for_me.bytes())[..] else {
            panic!("one messageDeletes (1)");
        };
        let [(1, conversation), (2, first), (2, second)] =
            wire::by_number(deletes.bytes())[..]
        else {
            panic!("a conversation (1) and two messages (2)");
        };
        assert_eq!(
            wire::fields(conversation.bytes()),
            [(kind, Value::Bytes(&id))]
        );
        assert_addresses(first, ALICE.into(), 1_000);
        assert_addresses(second, CAROL.into(), 2_000);
    }
    // A PNI author's binary form is its kind byte and its 16.
    assert_eq!(CAROL.service_id_binary()[0], 0x01);
}

/// A `ConversationDelete` (`DeleteForMe` 2): the conversation (1), its most
/// recent messages (2), whether it is deleted whole (3) and its most recent
/// messages that don't expire (4).
#[test]
fn delete_for_me_conversation() {
    for full in [true, false] {
        let sync = sync_bytes(delete_conversation_sync(
            ConversationIdentifier::from_service_id(CAROL.into()),
            [
                AddressableMessage::new(CAROL.into(), 3_000),
                AddressableMessage::new(ALICE.into(), 2_000),
            ],
            [AddressableMessage::new(ALICE.into(), 1_000)],
            full,
            &mut csprng(),
        ));

        let [(22, delete_for_me)] = without_padding(&sync)[..] else {
            panic!("one deleteForMe (22)");
        };
        let [(2, delete)] = wire::by_number(delete_for_me.bytes())[..] else {
            panic!("one conversationDeletes (2)");
        };
        let [(1, conversation), (2, newest), (2, older), (3, Value::Varint(is_full_delete)), (4, lasting)] =
            wire::by_number(delete.bytes())[..]
        else {
            panic!("the conversation, two recent messages, isFullDelete and one lasting message");
        };
        assert_eq!(
            wire::fields(conversation.bytes()),
            [(4, Value::Bytes(&CAROL.service_id_binary()))]
        );
        assert_addresses(newest, CAROL.into(), 3_000);
        assert_addresses(older, ALICE.into(), 2_000);
        assert_eq!(is_full_delete, u64::from(full));
        assert_addresses(lasting, ALICE.into(), 1_000);
    }
}

/// A conversation delete without recent messages is a
/// `LocalOnlyConversationDelete` (`DeleteForMe` 3) of the conversation (1)
/// alone, whether it is deleted whole or not, and no `ConversationDelete`
/// (2), which receivers drop when it names no message.
#[test]
fn delete_for_me_local_only_conversation() {
    for full in [true, false] {
        let sync = sync_bytes(delete_conversation_sync(
            ConversationIdentifier::from_group_id(&GROUP),
            [],
            [],
            full,
            &mut csprng(),
        ));

        let [(22, delete_for_me)] = without_padding(&sync)[..] else {
            panic!("one deleteForMe (22)");
        };
        let [(3, delete)] = wire::by_number(delete_for_me.bytes())[..] else {
            panic!("one localOnlyConversationDeletes (3)");
        };
        let [(1, conversation)] = wire::by_number(delete.bytes())[..] else {
            panic!("the conversation (1) alone");
        };
        assert_eq!(
            wire::fields(conversation.bytes()),
            [(2, Value::Bytes(&GROUP[..]))]
        );
    }
}

/// A `Request` (4) of its type (1), the enum's number in the proto.
fn assert_requests(request_type: request::Type, number: u64) {
    let sync = sync_bytes(sync_request(request_type, &mut csprng()));

    let [(4, request)] = without_padding(&sync)[..] else {
        panic!("one request (4)");
    };
    assert_eq!(wire::fields(request.bytes()), [(1, Value::Varint(number))]);
}

#[test]
fn request_keys() {
    assert_requests(request::Type::Keys, 5);
}

#[test]
fn request_contacts() {
    assert_requests(request::Type::Contacts, 1);
}

#[test]
fn request_configuration() {
    assert_requests(request::Type::Configuration, 4);
}

/// A `FetchLatest` (12) of the storage manifest (its type, 1, is 2).
#[test]
fn fetch_latest() {
    let sync = sync_bytes(fetch_latest_sync(
        fetch_latest::Type::StorageManifest,
        &mut csprng(),
    ));

    let [(12, fetch)] = without_padding(&sync)[..] else {
        panic!("one fetchLatest (12)");
    };
    assert_eq!(wire::fields(fetch.bytes()), [(1, Value::Varint(2))]);
}

/// The padding is the caller's generator's: the same seed, the same bytes.
#[test]
fn padding_comes_from_the_callers_generator() {
    let read = || sync_bytes(read_sync([(ALICE, 1_000)], &mut csprng()));

    assert_eq!(read(), read());
}
