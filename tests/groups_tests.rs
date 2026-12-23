//! `GroupsManager` against a groups server on zkgroup's own parameters:
//! leaving and renaming a group, its state and its log, the account's
//! credentials, and the server's refusals.

mod common;

use std::{pin::pin, rc::Rc, time::Duration};

use futures::future::{self, Either};
use http::{header, Method, StatusCode};
use libsignal_service::{
    groups_v2::{
        AccessRequired, GroupChange, GroupChangeResponse, GroupCredentials,
        GroupDecodingError, GroupJoinInfo, GroupLogPage, GroupLogStates,
        GroupOperations, GroupRefusal, GroupResponse, GroupTitleTooLong,
        GroupsManager, NextGroupLogPage, MAX_ENCRYPTED_TITLE_LEN,
    },
    prelude::ProtobufMessage as _,
    proto::{
        self,
        access_control::AccessRequired as WireAccess,
        group_attribute_blob::Content as Blob,
        group_change::{
            actions::{
                AddMemberAction, DeleteMemberAction,
                DeleteMemberPendingAdminApprovalAction,
                DeleteMemberPendingProfileKeyAction, ModifyTitleAction,
            },
            Actions,
        },
        group_changes::GroupChangeState,
        member::Role,
        GroupChanges, GroupContextV2, Member,
    },
    protocol::{Aci, Pni, ServiceId},
    push_service::ServiceError,
    transport::{Clock as _, EndpointKind, TransportErrorKind},
    websocket::Identified,
    zkgroup::groups::GroupMasterKey,
};
use serde_json::json;
use uuid::Uuid;

use common::{groups::*, *};

fn ann() -> Aci {
    Aci::from(Uuid::from_u128(0xa1 << 120))
}

const PNI: Uuid = Uuid::from_u128(0x9e << 120);
const DAY: Duration = Duration::from_secs(86_400);

/// The account under test, with a phone number.
fn numbered() -> Account {
    Account {
        aci: Aci::from(ACI),
        pni: Some(Pni::from(PNI)),
        salt: None,
    }
}

fn numberless() -> Account {
    Account {
        pni: None,
        salt: Some([0x5a; 16]),
        ..numbered()
    }
}

fn manager(server: &Rc<GroupsServer>, salt: Option<[u8; 16]>) -> GroupsManager {
    GroupsManager::new(
        ACI.into(),
        salt,
        server.push_service(),
        server.public_params(),
        server.clock.clone(),
    )
}

/// What `manager` makes of the credentials the chat service answers for
/// `account` on the account's socket, and the request's path.
async fn fetch_credentials(
    server: &GroupsServer,
    manager: &GroupsManager,
    account: Account,
) -> (Result<GroupCredentials, ServiceError>, String) {
    let answer = |path: &str| server.credentials(account, path);
    ask_for_credentials(server, manager, answer).await
}

/// The same of what `answer` gives for the request's path.
async fn ask_for_credentials(
    server: &GroupsServer,
    manager: &GroupsManager,
    answer: impl FnOnce(&str) -> Vec<u8>,
) -> (Result<GroupCredentials, ServiceError>, String) {
    let (service, transport) = push_service();
    let mut chat = transport.accept_socket(&[]);
    let (mut ws, task) = service
        .ws::<Identified>(
            "/v1/websocket/",
            "/v1/keepalive",
            &[],
            Some(credentials()),
            &mut rand::rng(),
            server.clock.clone(),
        )
        .await
        .unwrap();
    let answered = async {
        let request = sent_request(chat.next_sent().await);
        assert_eq!(request.verb(), "GET");
        let path = request.path().to_owned();
        chat.respond(request.id(), 200, &answer(&path));
        path
    };
    let asked =
        pin!(future::join(manager.fetch_credentials(&mut ws), answered));
    let task = pin!(task);
    match future::select(asked, task).await {
        Either::Left((answer, _)) => answer,
        Either::Right((end, _)) => panic!("the socket ended: {end:?}"),
    }
}

/// The account at the groups server, with its credentials.
struct Client {
    server: Rc<GroupsServer>,
    manager: GroupsManager,
    credentials: GroupCredentials,
    master_key: GroupMasterKey,
}

impl Client {
    async fn new(server: Rc<GroupsServer>, account: Account) -> Self {
        let manager = manager(&server, account.salt);
        let (credentials, _) =
            fetch_credentials(&server, &manager, account).await;
        Self {
            manager,
            credentials: credentials.unwrap(),
            server,
            master_key: GroupMasterKey::new(MASTER_KEY),
        }
    }

    /// In a group Ann made, as one of its members.
    async fn member() -> Self {
        let server = GroupsServer::new(ann());
        server.edit(|group| {
            group
                .members
                .push(server.seal.member(ACI.into(), Role::Default))
        });
        Self::new(server, numbered()).await
    }

    /// Waiting for an admin of Ann's group to let it in.
    async fn requester() -> Self {
        let server = GroupsServer::new(ann());
        server.edit(|group| {
            group
                .members_pending_admin_approval
                .push(server.seal.requesting(ACI.into()));
            group.access_control.as_mut().unwrap().add_from_invite_link =
                WireAccess::Administrator.into();
        });
        Self::new(server, numbered()).await
    }

    fn operations(&self) -> GroupOperations {
        GroupOperations::new(self.server.seal.0)
    }

    /// Takes the account's request to join back.
    fn cancel(&self) -> Actions {
        let cancel = self
            .operations()
            .build_remove_requesting_member_action(ACI.into());
        Actions {
            delete_members_pending_admin_approval: vec![cancel],
            ..Default::default()
        }
    }

    async fn patch(
        &self,
        version: u32,
        actions: Actions,
    ) -> Result<GroupChangeResponse, ServiceError> {
        self.manager
            .patch_group(
                &mut rand::rng(),
                &self.credentials,
                self.master_key,
                version,
                actions,
            )
            .await
    }

    async fn fetch(&self) -> Result<GroupResponse, ServiceError> {
        self.manager
            .fetch_group(&mut rand::rng(), &self.credentials, self.master_key)
            .await
    }

    async fn join_info(&self) -> Result<GroupJoinInfo, ServiceError> {
        self.manager
            .fetch_join_info(
                &mut rand::rng(),
                &self.credentials,
                self.master_key,
            )
            .await
    }

    async fn log(
        &self,
        from: u32,
        states: GroupLogStates,
    ) -> Result<GroupLogPage, ServiceError> {
        self.manager
            .fetch_group_log(
                &mut rand::rng(),
                &self.credentials,
                self.master_key,
                from,
                states,
            )
            .await
    }
}

/// No state asked for with the log's entries.
const NONE: GroupLogStates = GroupLogStates {
    first: false,
    last: false,
};

/// The refusal `result` ended in.
fn refusal<T: std::fmt::Debug>(
    result: Result<T, ServiceError>,
) -> GroupRefusal {
    match result {
        Err(ServiceError::GroupRefused(refusal)) => refusal,
        other => panic!("not refused: {other:?}"),
    }
}

/// A rename sends the encrypted title alone, for the next version, and gives
/// back the change as the server signed it, which the members it is passed on
/// to read, and the endorsements of a member.
#[tokio::test]
async fn patch_group_rename_encrypts_title() {
    let client = Client::member().await;
    let operations = client.operations();
    let rename = |title: &str| {
        operations.build_modify_title_action(title, &mut rand::rng())
    };
    let actions = Actions {
        modify_title: Some(rename("Sea").unwrap()),
        ..Default::default()
    };
    let changed = client.patch(0, actions).await.unwrap();

    let request = client.server.take_one();
    assert_eq!(request.method, Method::PATCH);
    assert_eq!(request.url, "https://storage.test/v2/groups/");
    assert_eq!(request.endpoint, EndpointKind::Storage);
    assert_eq!(
        request.header(header::CONTENT_TYPE),
        Some("application/x-protobuf")
    );
    let mut sent = Actions::decode(&request.body[..]).unwrap();
    let title = sent.modify_title.take().unwrap().title;
    assert_eq!(
        client.server.seal.open(&title),
        Some(Blob::Title("Sea".into()))
    );
    let version = Actions {
        version: 1,
        ..Default::default()
    };
    assert_eq!(sent, version, "and nothing else");

    assert_eq!(client.server.state().title, title);
    let changes = &changed.changes;
    assert_eq!((changes.version, changes.editor), (1, Some(aci())));
    assert!(
        matches!(&changes.changes[..], [GroupChange::Title(t)] if t == "Sea"),
        "{changes:?}"
    );
    assert!(changed.endorsements.is_some());

    // As Ann reads it in the message that tells her.
    let context = GroupContextV2 {
        master_key: Some(MASTER_KEY.to_vec()),
        revision: Some(1),
        group_change: Some(changed.signed_change.encode_to_vec()),
    };
    let told = manager(&client.server, None)
        .decrypt_group_context(&context)
        .unwrap()
        .unwrap();
    assert_eq!((told.version, told.editor), (1, Some(aci())));

    // At most 1,024 encrypted bytes, as Desktop has it.
    let longest = "x".repeat(988);
    assert_eq!(
        rename(&longest).unwrap().title.len(),
        MAX_ENCRYPTED_TITLE_LEN
    );
    let encrypted_len = 1025;
    assert_eq!(
        rename(&(longest + "x")),
        Err(GroupTitleTooLong { encrypted_len })
    );
}

fn aci() -> ServiceId {
    Aci::from(ACI).into()
}

/// A member leaves by removing itself: the change says so, no endorsements
/// come with it, and the group is closed to it from then on.
#[tokio::test]
async fn patch_group_leave_member() {
    let client = Client::member().await;
    let leave = client.operations().build_remove_member_action(ACI.into());
    let actions = Actions {
        delete_members: vec![leave],
        ..Default::default()
    };
    let left = client.patch(0, actions).await.unwrap();

    let sent = Actions::decode(&client.server.take_one().body[..]).unwrap();
    let expected = Actions {
        version: 1,
        delete_members: vec![DeleteMemberAction {
            deleted_user_id: client.server.seal.id(Aci::from(ACI)),
        }],
        ..Default::default()
    };
    assert_eq!(sent, expected);
    assert!(
        matches!(&left.changes.changes[..], [GroupChange::DeleteMember(gone)] if *gone == Aci::from(ACI)),
        "{left:?}"
    );
    assert!(left.endorsements.is_none(), "none for one that left");
    assert_eq!(client.server.state().members.len(), 1);
    assert_eq!(refusal(client.fetch().await), GroupRefusal::Forbidden);
}

/// Someone invited declines by taking back its own invitation, by the id it
/// was invited by: its ACI or its PNI.
#[tokio::test]
async fn patch_group_leave_invited() {
    for invited in [aci(), ServiceId::Pni(PNI.into())] {
        let server = GroupsServer::new(ann());
        server.edit(|group| {
            group
                .members_pending_profile_key
                .push(server.seal.invited(invited, ann()))
        });
        let client = Client::new(server, numbered()).await;
        let decline = client
            .operations()
            .build_remove_pending_member_action(invited);
        let actions = Actions {
            delete_members_pending_profile_key: vec![decline],
            ..Default::default()
        };
        let declined = client.patch(0, actions).await.unwrap();

        let sent = Actions::decode(&client.server.take_one().body[..]).unwrap();
        let expected = Actions {
            version: 1,
            delete_members_pending_profile_key: vec![
                DeleteMemberPendingProfileKeyAction {
                    deleted_user_id: client.server.seal.id(invited),
                },
            ],
            ..Default::default()
        };
        assert_eq!(sent, expected);
        assert!(
            matches!(&declined.changes.changes[..], [GroupChange::DeletePendingMember(gone)] if *gone == invited),
            "{declined:?}"
        );
        let state = client.server.state();
        assert!(state.members_pending_profile_key.is_empty());
    }
}

/// One waiting to be let in takes its request back.
#[tokio::test]
async fn patch_group_cancel_request() {
    let client = Client::requester().await;
    let cancelled = client.patch(0, client.cancel()).await.unwrap();

    let sent = Actions::decode(&client.server.take_one().body[..]).unwrap();
    let expected = Actions {
        version: 1,
        delete_members_pending_admin_approval: vec![
            DeleteMemberPendingAdminApprovalAction {
                deleted_user_id: client.server.seal.id(Aci::from(ACI)),
            },
        ],
        ..Default::default()
    };
    assert_eq!(sent, expected);
    assert!(
        matches!(&cancelled.changes.changes[..], [GroupChange::DeleteRequestingMember(gone)] if *gone == Aci::from(ACI)),
        "{cancelled:?}"
    );
    let state = client.server.state();
    assert!(state.members_pending_admin_approval.is_empty());
}

/// Nobody tells one waiting to be let in of the group's changes, and the
/// group's state and log are closed to it: the join info has the version to
/// take its request back from after a conflict, and is closed to it too once
/// the request is gone.
#[tokio::test]
async fn a_request_is_cancelled_from_the_join_infos_version() {
    let client = Client::requester().await;
    let seal = client.server.seal;
    client.server.edit(|group| {
        let description = Blob::DescriptionText(" By the water ".into());
        group.description = seal.blob(description);
        group.avatar_url = "groups/avatar".into();
    });
    client.server.rename(ann(), "River");
    let conflict = client.patch(0, client.cancel()).await;
    assert_eq!(refusal(conflict), GroupRefusal::Conflict);
    assert_eq!(refusal(client.fetch().await), GroupRefusal::Forbidden);
    let log = client.log(0, NONE).await;
    assert_eq!(refusal(log), GroupRefusal::Forbidden);
    client.server.take_seen();

    let info = client.join_info().await.unwrap();
    let request = client.server.take_one();
    assert_eq!(request.method, Method::GET);
    assert_eq!(request.url, "https://storage.test/v2/groups/join/");
    assert_eq!(request.endpoint, EndpointKind::Storage);
    let expected = GroupJoinInfo {
        title: "River".into(),
        description_text: Some("By the water".into()),
        avatar: "groups/avatar".into(),
        member_count: 1,
        add_from_invite_link: AccessRequired::Administrator,
        version: 1,
        pending_admin_approval: true,
    };
    assert_eq!(info, expected);

    let cancelled = client.patch(info.version, client.cancel()).await;
    assert_eq!(cancelled.unwrap().changes.version, 2);
    assert_eq!(refusal(client.join_info().await), GroupRefusal::Forbidden);
}

/// An answer whose change is of another version than the one asked for isn't
/// taken for it.
#[tokio::test]
async fn patch_group_answer_is_of_the_version_asked_for() {
    let client = Client::member().await;
    for version in [0, 2] {
        let change = client.server.sign(Actions {
            version,
            ..Default::default()
        });
        client.server.answer(ok(&proto::GroupChangeResponse {
            group_change: Some(change),
            ..Default::default()
        }));
        let answered = client.patch(0, Actions::default()).await;
        assert!(
            matches!(answered, Err(ServiceError::InvalidFrame { .. })),
            "{version}: {answered:?}"
        );
    }
}

/// A change from a version the group has moved on from is a conflict of its
/// own, and changes nothing; from the version it is at now, it goes through.
#[tokio::test]
async fn conflict_409_returned_typed() {
    let client = Client::member().await;
    client.server.rename(ann(), "River");
    let rename = |title: &str| Actions {
        modify_title: Some(
            client
                .operations()
                .build_modify_title_action(title, &mut rand::rng())
                .unwrap(),
        ),
        ..Default::default()
    };
    assert_eq!(
        refusal(client.patch(0, rename("Sea")).await),
        GroupRefusal::Conflict
    );
    assert_eq!(client.server.state().version, 1);
    let changed = client.patch(1, rename("Sea")).await.unwrap();
    assert_eq!(changed.changes.version, 2);
}

/// Each of the groups server's refusals is its own; a rate limit, a version
/// of the client it no longer takes and a failure of the server are what they
/// are on every endpoint.
#[tokio::test]
async fn refusals_are_typed() {
    let client = Client::member().await;
    for (status, expected) in [
        (400, GroupRefusal::Invalid { message: None }),
        (401, GroupRefusal::Credential),
        (403, GroupRefusal::Forbidden),
        (404, GroupRefusal::NotFound),
        (409, GroupRefusal::Conflict),
        (423, GroupRefusal::Terminated),
    ] {
        for _ in 0..5 {
            client.server.answer(signal(Answer::status(status)));
        }
        assert_eq!(refusal(client.fetch().await), expected);
        assert_eq!(refusal(client.join_info().await), expected);
        assert_eq!(refusal(client.log(0, NONE).await), expected);
        let patched = client.patch(0, Actions::default()).await;
        assert_eq!(refusal(patched), expected);
        let joined = client
            .manager
            .fetch_joined_at_version(
                &mut rand::rng(),
                &client.credentials,
                client.master_key,
            )
            .await;
        assert_eq!(refusal(joined), expected);
    }

    // With the reason the server gives for a 400.
    let said = json!({"code": 400, "message": "already in the group"});
    client.server.answer(signal(Answer::json(400, said)));
    let message = Some("already in the group".to_owned());
    assert_eq!(
        refusal(client.patch(0, Actions::default()).await),
        GroupRefusal::Invalid { message }
    );

    client
        .server
        .answer(signal(Answer::status(429).with_header("retry-after", "7")));
    let limited = client.fetch().await;
    assert!(
        matches!(
            limited,
            Err(ServiceError::RateLimitExceeded { retry_after: Some(wait) })
                if wait == Duration::from_secs(7)
        ),
        "{limited:?}"
    );
    client.server.answer(signal(Answer::status(499)));
    let deprecated = client.fetch().await;
    assert!(
        matches!(deprecated, Err(ServiceError::DeprecatedVersion)),
        "{deprecated:?}"
    );
    client.server.answer(signal(Answer::status(503)));
    let failed = client.fetch().await;
    assert!(
        matches!(
            failed,
            Err(ServiceError::UnhandledResponseCode { status, .. })
                if status == StatusCode::SERVICE_UNAVAILABLE
        ),
        "{failed:?}"
    );
}

/// A refusal that isn't from Signal's own servers says nothing about the
/// group or the client: read as the groups server's, a 403 would be a removal
/// from the group, and a 499 an end to every request. A 429 is a rate limit
/// whoever gives it.
#[tokio::test]
async fn a_refusal_from_in_front_of_signal_is_not_the_groups_servers() {
    let client = Client::member().await;
    for status in [
        302, 400, 401, 403, 404, 409, 410, 413, 423, 499, 500, 503, 508,
    ] {
        client.server.answer(Answer::status(status));
        let refused = client.fetch().await;
        assert!(
            matches!(
                refused,
                Err(ServiceError::NotFromSignal { status: got }) if got == status
            ),
            "{refused:?}"
        );
    }
    client
        .server
        .answer(Answer::status(429).with_header("retry-after", "7"));
    let limited = client.fetch().await;
    assert!(
        matches!(
            limited,
            Err(ServiceError::RateLimitExceeded { retry_after: Some(wait) })
                if wait == Duration::from_secs(7)
        ),
        "{limited:?}"
    );
}

/// The state comes from `/v2/groups/`, with the members' endorsements for a
/// member and none for someone invited.
#[tokio::test]
async fn fetch_uses_v2_groups() {
    let client = Client::member().await;
    let fetched = client.fetch().await.unwrap();
    let request = client.server.take_one();
    assert_eq!(request.method, Method::GET);
    assert_eq!(request.url, "https://storage.test/v2/groups/");
    assert_eq!(request.endpoint, EndpointKind::Storage);

    let group = &fetched.group;
    assert_eq!((group.title.as_str(), group.version), ("Lake", 0));
    let members: Vec<_> = group.members.iter().map(|m| m.aci).collect();
    assert_eq!(members, [ann(), ACI.into()]);
    let endorsements = fetched.endorsements.unwrap();
    let received = endorsements.receive_with_service_ids(
        members.into_iter().map(ServiceId::from).collect::<Vec<_>>(),
        client.server.clock.now().into(),
        &client.server.seal.0,
        client.server.public_params(),
    );
    assert_eq!(received.unwrap().len(), 2);

    let server = GroupsServer::new(ann());
    server.edit(|group| {
        group
            .members_pending_profile_key
            .push(server.seal.invited(aci(), ann()))
    });
    let invited = Client::new(server, numbered()).await;
    let fetched = invited.fetch().await.unwrap();
    assert_eq!(fetched.group.members_pending_profile_key.len(), 1);
    assert!(fetched.endorsements.is_none());
}

/// The log comes in pages, each 206 naming the next, up to the last, which
/// has the endorsements; the three query parameters say which states it holds
/// and which changes this crate reads.
#[tokio::test]
async fn logs_206_paging() {
    let client = Client::member().await;
    for title in ["1", "2", "3", "4"] {
        client.server.rename(ann(), title);
    }
    client.server.log_page.set(2);

    let mut titles = Vec::new();
    let mut pages = Vec::new();
    let mut from = 0;
    loop {
        let states = GroupLogStates {
            first: from == 0,
            last: true,
        };
        let page = client.log(from, states).await.unwrap();
        let request = client.server.take_one();
        assert_eq!(
            request.url,
            format!(
                "https://storage.test/v2/groups/logs/{from}?includeFirstState={}&includeLastState=true&maxSupportedChangeEpoch=7",
                from == 0
            )
        );
        let cached =
            header::HeaderName::from_static("cached-send-endorsements");
        assert_eq!(request.header(cached), Some("0"));
        for entry in &page.entries {
            let changes = entry.changes.as_ref().unwrap();
            assert_eq!(changes.version, entry.version);
            for change in &changes.changes {
                match change {
                    GroupChange::Title(title) => titles.push(title.clone()),
                    other => panic!("{other:?}"),
                }
            }
        }
        let entries: Vec<_> = page
            .entries
            .iter()
            .map(|entry| (entry.version, entry.state.is_some()))
            .collect();
        pages.push((entries, page.next, page.endorsements.is_some()));
        match page.next {
            Some(next) => from = next.from,
            None => break,
        }
    }
    assert_eq!(titles, ["1", "2", "3", "4"]);
    let next = |from| {
        Some(NextGroupLogPage {
            from,
            current_version: 4,
        })
    };
    assert_eq!(
        pages,
        [
            (vec![(0, true), (1, false)], next(2), false),
            (vec![(2, false), (3, false)], next(4), false),
            (vec![(4, true)], None, true),
        ]
    );
}

/// A partial page that doesn't say where the log goes on, that says so
/// without getting any further, or that leaves out the version asked for, is
/// an error, not the log's end.
#[tokio::test]
async fn a_partial_log_without_its_range_is_an_error() {
    let client = Client::member().await;
    for range in [
        None,
        Some("versions 3-4"),
        Some("versions */9"),
        Some("bytes 3-4/9"),
        Some("versions 3-2/9"),
        Some("versions 1-2/9"),
        Some("versions 4-5/9"),
        Some("versions x-5/9"),
        Some("versions 3-5/4"),
        Some("versions 3-4294967295/4294967295"),
        Some("versions 3-4294967296/4294967296"),
    ] {
        let mut answer = signal(Answer::status(206));
        if let Some(range) = range {
            answer = answer.with_header("content-range", range);
        }
        client.server.answer(answer);
        let page = client.log(3, NONE).await;
        assert!(
            matches!(page, Err(ServiceError::InvalidFrame { .. })),
            "{range:?}: {page:?}"
        );
    }

    // One that starts before it covers it too, and one may end the log.
    for (range, current_version) in
        [("versions 2-4/9", 9), ("versions 3-4/4", 4)]
    {
        let answer = signal(Answer::status(206));
        client
            .server
            .answer(answer.with_header("content-range", range));
        let page = client.log(3, NONE).await.unwrap();
        let next = NextGroupLogPage {
            from: 5,
            current_version,
        };
        assert_eq!(page.next, Some(next), "{range}");
    }
}

/// A change of a newer epoch comes as its state alone. One the server made
/// before it named groups in its changes, or signed them, reads as any other,
/// and so does one of an epoch this crate reads that holds a field it doesn't
/// know: the server's own epoch says that it can be left out.
#[tokio::test]
async fn a_log_holds_changes_of_every_age() {
    let client = Client::member().await;
    let seal = client.server.seal;
    let title = |title: &str| seal.blob(Blob::Title(title.into()));
    let actions = |version, name: &str| Actions {
        source_user_id: seal.id(ann()),
        version,
        modify_title: Some(ModifyTitleAction { title: title(name) }),
        ..Default::default()
    };
    let mut old = client.server.sign(actions(1, "Old"));
    old.server_signature.clear();
    client.server.log(old, |group| group.title = title("Old"));
    let mut newer = client.server.sign(actions(2, "Newer"));
    newer.change_epoch = 8;
    client
        .server
        .log(newer, |group| group.title = title("Newer"));
    let more = with_unknown_action(actions(3, "More"));
    let more = client.server.sign_encoded(more);
    client.server.log(more, |group| group.title = title("More"));

    let page = client.log(1, NONE).await.unwrap();
    let [old, newer, more] = &page.entries[..] else {
        panic!("{page:?}")
    };
    assert_eq!((old.version, newer.version, more.version), (1, 2, 3));
    let changes = &more.changes.as_ref().unwrap().changes;
    assert!(matches!(&changes[..], [GroupChange::Title(t)] if t == "More"));
    let changes = old.changes.as_ref().unwrap();
    assert_eq!(changes.group_id, seal.0.get_group_identifier());
    assert!(
        matches!(&changes.changes[..], [GroupChange::Title(t)] if t == "Old")
    );
    assert!(newer.changes.is_none());
    assert_eq!(newer.state.as_ref().unwrap().title, "Newer");
}

/// A change that doesn't read costs the log nothing where its state is there,
/// as for the version the log is read from. Without it, nothing after it could
/// be applied, and the page is an error.
#[tokio::test]
async fn an_entrys_state_stands_in_for_a_change_that_does_not_read() {
    let client = Client::member().await;
    let nobody_added = client.server.sign(Actions {
        version: 1,
        add_members: vec![AddMemberAction::default()],
        ..Default::default()
    });
    client.server.log(nobody_added, |_| ());
    client.server.rename(ann(), "Sea");

    let first = GroupLogStates {
        first: true,
        ..NONE
    };
    let page = client.log(1, first).await.unwrap();
    let [unread, renamed] = &page.entries[..] else {
        panic!("{page:?}")
    };
    assert_eq!((unread.version, renamed.version), (1, 2));
    assert!(unread.changes.is_none());
    assert_eq!(unread.state.as_ref().unwrap().version, 1);
    let changes = &renamed.changes.as_ref().unwrap().changes;
    assert!(matches!(&changes[..], [GroupChange::Title(t)] if t == "Sea"));

    let without = client.log(1, NONE).await;
    assert!(
        matches!(
            without,
            Err(ServiceError::GroupsV2DecryptionError(
                GroupDecodingError::WrongBlob
            ))
        ),
        "{without:?}"
    );
}

/// An entry that says nothing, or whose change and state are of two versions,
/// is an error.
#[tokio::test]
async fn a_log_entry_is_of_one_version() {
    let client = Client::member().await;
    let state = client.server.state();
    let mut newer = client.server.sign(Actions {
        version: 1,
        ..Default::default()
    });
    let change = newer.clone();
    newer.change_epoch = 8;
    for (group_change, group_state) in [
        (None, None),
        (Some(newer), None),
        (Some(change), Some(state)),
    ] {
        let answer = GroupChanges {
            group_changes: vec![GroupChangeState {
                group_change,
                group_state,
            }],
            ..Default::default()
        };
        client.server.answer(ok(&answer));
        let page = client.log(0, NONE).await;
        assert!(page.is_err(), "{page:?}");
    }
}

/// Where the account's part of the log starts.
#[tokio::test]
async fn joined_at_version_is_the_members() {
    let server = GroupsServer::new(ann());
    server.edit(|group| {
        group.members.push(Member {
            joined_at_version: 7,
            ..server.seal.member(ACI.into(), Role::Default)
        })
    });
    let client = Client::new(server, numbered()).await;
    let joined = client
        .manager
        .fetch_joined_at_version(
            &mut rand::rng(),
            &client.credentials,
            client.master_key,
        )
        .await;
    assert_eq!(joined.unwrap(), 7);
    let request = client.server.take_one();
    assert_eq!(
        request.url,
        "https://storage.test/v2/groups/joined_at_version"
    );
}

/// A group's avatar comes from CDN0, which learns nothing of the account, and
/// reads with the group's key: the longest one taken comes whole, and a byte
/// more is an error, not an avatar that doesn't decrypt, with nothing read
/// after it.
#[tokio::test]
async fn an_avatar_has_at_most_10_mib() {
    let server = GroupsServer::new(ann());
    let manager = manager(&server, None);
    let path = "groups/lake/avatar";
    let limit = 10 * 1024 * 1024;
    // What the blob and its encryption add.
    let avatar = vec![0xa7; limit - 38];
    let mut sealed = server.seal.blob(Blob::Avatar(avatar.clone()));
    assert_eq!(sealed.len(), limit);

    server.answer(Answer::body(200, sealed.clone()));
    let read = manager.retrieve_avatar(path, server.seal.0).await.unwrap();
    assert!(read == Some(avatar), "{:?} bytes", read.map(|a| a.len()));
    let request = server.take_one();
    assert_eq!(request.url, "https://cdn0.test/groups/lake/avatar");
    assert_eq!(request.header(header::AUTHORIZATION), None);

    sealed.push(0);
    let broken_off = Err(TransportErrorKind::Closed);
    server.answer(Answer::chunks(200, vec![Ok(sealed.into()), broken_off]));
    let longer = manager.retrieve_avatar(path, server.seal.0).await;
    let longer = longer.map(|read| read.map(|avatar| avatar.len()));
    assert!(
        matches!(longer, Err(ServiceError::InvalidFrame { .. })),
        "{longer:?}"
    );
}

/// An account without a phone number receives its credentials with its auth
/// credential salt, and the groups server takes them. Without the salt, or
/// with another, there are none.
#[tokio::test]
async fn numberless_credentials_without_pni() {
    let server = GroupsServer::new(ann());
    server.edit(|group| {
        group
            .members
            .push(server.seal.member(ACI.into(), Role::Default))
    });
    let client = Client::new(server.clone(), numberless()).await;
    assert_eq!(client.fetch().await.unwrap().group.members.len(), 2);

    let without = manager(&server, None);
    let (none, _) = fetch_credentials(&server, &without, numberless()).await;
    assert!(
        matches!(none, Err(ServiceError::NoAuthCredentialSalt)),
        "{none:?}"
    );
    let another = manager(&server, Some([1; 16]));
    let (none, _) = fetch_credentials(&server, &another, numberless()).await;
    assert!(
        matches!(none, Err(ServiceError::ZkGroupVerificationFailure(_))),
        "{none:?}"
    );
}

/// The credentials are asked for on the account's own socket, for today and
/// the seven days after it, and are good on each of those days alone, once
/// they were kept and read back too. Their `Debug` prints no credential.
#[tokio::test]
async fn credentials_are_kept_for_eight_days() {
    let mut client = Client::member().await;
    let (fetched, path) =
        fetch_credentials(&client.server, &client.manager, numbered()).await;
    // 2023-11-14, the test clock's day.
    assert_eq!(
        path,
        "/v1/certificate/auth/group?redemptionStartSeconds=1699920000&redemptionEndSeconds=1700524800&v101=true"
    );
    let bytes = fetched.unwrap().serialize();
    client.credentials = GroupCredentials::deserialize(&bytes).unwrap();
    assert!(GroupCredentials::deserialize(&bytes[..bytes.len() - 1]).is_err());
    assert_eq!(
        format!("{:?}", client.credentials),
        "GroupCredentials { days: [1699920000, 1700006400, 1700092800, 1700179200, 1700265600, 1700352000, 1700438400, 1700524800], .. }"
    );

    // An answer without today's is refused, not kept.
    let none = |_: &str| br#"{"credentials":[],"pni":null}"#.to_vec();
    let (none, _) =
        ask_for_credentials(&client.server, &client.manager, none).await;
    assert!(
        matches!(none, Err(ServiceError::InvalidFrame { .. })),
        "{none:?}"
    );

    for _ in 0..8 {
        assert!(client.credentials.cover(client.server.clock.now()));
        client.fetch().await.unwrap();
        client.server.clock.advance(DAY);
    }
    assert!(!client.credentials.cover(client.server.clock.now()));
    client.server.take_seen();
    let too_late = client.fetch().await;
    assert!(
        matches!(too_late, Err(ServiceError::NoGroupCredentialForToday)),
        "{too_late:?}"
    );
    assert!(client.server.take_seen().is_empty(), "nothing was asked");
}
