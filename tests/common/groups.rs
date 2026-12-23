//! A small groups server: one group on zkgroup's own server parameters, its
//! members' credentials and presentations verified, its changes signed. It
//! applies the changes `GroupOperations` builds to leave or rename a group,
//! and answers what a test scripted instead where one did.

use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    rc::Rc,
};

use base64::prelude::*;
use futures::future::LocalBoxFuture;
use http::{header, HeaderMap, Method};
use libsignal_service::{
    prelude::ProtobufMessage as _,
    proto::{
        access_control::AccessRequired,
        group_attribute_blob::Content as Blob,
        group_change::{actions::ModifyTitleAction, Actions},
        group_changes::GroupChangeState,
        member::Role,
        AccessControl, Group, GroupAttributeBlob, GroupChange,
        GroupChangeResponse, GroupChanges, GroupJoinInfo, GroupResponse,
        Member, MemberPendingAdminApproval, MemberPendingProfileKey,
    },
    protocol::{Aci, Pni, ServiceId},
    push_service::PushService,
    transport::{
        Clock, HttpBody, HttpRequest, HttpResponse, Transport, TransportError,
        WsConnect, WsUpgrade,
    },
    zkgroup::{
        self,
        auth::{
            AnyAuthCredentialPresentation, AuthCredentialWithPniZkcResponse,
        },
        groups::{
            GroupMasterKey, GroupPublicParams, GroupSecretParams,
            GroupSendDerivedKeyPair, GroupSendEndorsementsResponse,
        },
        profiles::ProfileKey,
        ServerPublicParams, ServerSecretParams, Timestamp, SECONDS_PER_DAY,
    },
};
use serde_json::json;

use super::{environment, Answer, ManualClock, MemoryTransport, Seen};

pub const MASTER_KEY: [u8; 32] = [0x4d; 32];

/// An account as the chat service has it.
#[derive(Clone, Copy)]
pub struct Account {
    pub aci: Aci,
    pub pni: Option<Pni>,
    pub salt: Option<[u8; 16]>,
}

/// What the members of the group have: they encrypt, and the server doesn't
/// read.
#[derive(Clone, Copy)]
pub struct Seal(pub GroupSecretParams);

impl Seal {
    pub fn id(&self, id: impl Into<ServiceId>) -> Vec<u8> {
        zkgroup::serialize(&self.0.encrypt_service_id(id.into()))
    }

    /// `aci`'s profile key, made up from its first byte.
    pub fn profile_key(&self, aci: Aci) -> Vec<u8> {
        let key = self.0.encrypt_profile_key(profile_key(aci), aci);
        zkgroup::serialize(&key)
    }

    pub fn blob(&self, content: Blob) -> Vec<u8> {
        let blob = GroupAttributeBlob {
            content: Some(content),
        };
        self.text(&blob.encode_to_vec())
    }

    /// A member label's half, which is no [`Blob`].
    pub fn text(&self, plaintext: &[u8]) -> Vec<u8> {
        self.0
            .encrypt_blob_with_padding(rand::random(), plaintext, 0)
    }

    pub fn open(&self, blob: &[u8]) -> Option<Blob> {
        let blob = self.0.decrypt_blob_with_padding(blob).unwrap();
        GroupAttributeBlob::decode(&blob[..]).unwrap().content
    }

    pub fn member(&self, aci: Aci, role: Role) -> Member {
        Member {
            user_id: self.id(aci),
            profile_key: self.profile_key(aci),
            role: role.into(),
            ..Default::default()
        }
    }

    pub fn invited(
        &self,
        id: impl Into<ServiceId>,
        by: Aci,
    ) -> MemberPendingProfileKey {
        MemberPendingProfileKey {
            member: Some(Member {
                user_id: self.id(id),
                role: Role::Default.into(),
                ..Default::default()
            }),
            added_by_user_id: self.id(by),
            timestamp: 1_700_000_000_000,
        }
    }

    pub fn requesting(&self, aci: Aci) -> MemberPendingAdminApproval {
        MemberPendingAdminApproval {
            user_id: self.id(aci),
            profile_key: self.profile_key(aci),
            timestamp: 1_700_000_000_000,
            ..Default::default()
        }
    }
}

pub fn profile_key(aci: Aci) -> ProfileKey {
    ProfileKey::create([aci.service_id_binary()[0]; 32])
}

/// Who a presentation proves asks, by its encrypted ids.
struct Presenter {
    aci: Vec<u8>,
    pni: Vec<u8>,
}

impl Presenter {
    fn is(&self, id: &[u8]) -> bool {
        id == self.aci || id == self.pni
    }
}

pub struct GroupsServer {
    zkgroup: ServerSecretParams,
    pub seal: Seal,
    pub clock: Rc<ManualClock>,
    /// One entry per version, each with the state it left.
    log: RefCell<Vec<GroupChangeState>>,
    /// The most versions a page of the log holds.
    pub log_page: Cell<usize>,
    scripted: RefCell<VecDeque<Answer>>,
    transport: MemoryTransport,
}

impl GroupsServer {
    /// The group of [`MASTER_KEY`] at version 0, which `maker` made.
    pub fn new(maker: Aci) -> Rc<Self> {
        let seal = Seal(GroupSecretParams::derive_from_master_key(
            GroupMasterKey::new(MASTER_KEY),
        ));
        let state = Group {
            public_key: zkgroup::serialize(&seal.0.get_public_params()),
            title: seal.blob(Blob::Title("Lake".into())),
            access_control: Some(AccessControl {
                attributes: AccessRequired::Member.into(),
                members: AccessRequired::Member.into(),
                add_from_invite_link: AccessRequired::Unsatisfiable.into(),
                member_label: AccessRequired::Member.into(),
            }),
            members: vec![seal.member(maker, Role::Administrator)],
            ..Default::default()
        };
        // The first version isn't signed.
        let actions = Actions {
            source_user_id: seal.id(maker),
            ..Default::default()
        };
        let made = GroupChange {
            actions: actions.encode_to_vec(),
            ..Default::default()
        };
        Rc::new(Self {
            // `environment`'s.
            zkgroup: ServerSecretParams::generate([7; 32]),
            seal,
            clock: Rc::default(),
            log: RefCell::new(vec![GroupChangeState {
                group_change: Some(made),
                group_state: Some(state),
            }]),
            log_page: Cell::new(64),
            scripted: RefCell::default(),
            transport: MemoryTransport::default(),
        })
    }

    pub fn push_service(self: &Rc<Self>) -> PushService {
        PushService::new(environment(), None, self.clone()).unwrap()
    }

    pub fn public_params(&self) -> ServerPublicParams {
        self.zkgroup.get_public_params()
    }

    /// The current state.
    pub fn state(&self) -> Group {
        self.log
            .borrow()
            .last()
            .unwrap()
            .group_state
            .clone()
            .unwrap()
    }

    /// Edits the current state in place, with no version of its own.
    pub fn edit(&self, edit: impl FnOnce(&mut Group)) {
        let mut log = self.log.borrow_mut();
        edit(log.last_mut().unwrap().group_state.as_mut().unwrap());
    }

    /// Logs `change`, whatever it holds, as the version its actions name, and
    /// `edit` as what it does.
    pub fn log(&self, change: GroupChange, edit: impl FnOnce(&mut Group)) {
        let mut state = self.state();
        state.version = Actions::decode(&change.actions[..]).unwrap().version;
        edit(&mut state);
        self.log.borrow_mut().push(GroupChangeState {
            group_change: Some(change),
            group_state: Some(state),
        });
    }

    /// Renames the group as `by`.
    pub fn rename(&self, by: Aci, title: &str) {
        let title = self.seal.blob(Blob::Title(title.into()));
        let change = self.sign(Actions {
            source_user_id: self.seal.id(by),
            group_id: self.seal.0.get_group_identifier().to_vec(),
            version: self.state().version + 1,
            modify_title: Some(ModifyTitleAction {
                title: title.clone(),
            }),
            ..Default::default()
        });
        self.log(change, |state| state.title = title);
    }

    /// `actions`, signed as they are.
    pub fn sign(&self, actions: Actions) -> GroupChange {
        self.sign_encoded(actions.encode_to_vec())
    }

    /// The same of encoded ones, which may hold what `Actions` can't.
    pub fn sign_encoded(&self, actions: Vec<u8>) -> GroupChange {
        GroupChange {
            server_signature: self
                .zkgroup
                .sign(rand::random(), &actions)
                .to_vec(),
            actions,
            change_epoch: 0,
        }
    }

    /// Answers the next request with `answer`, whatever it asks.
    pub fn answer(&self, answer: Answer) {
        self.scripted.borrow_mut().push_back(answer);
    }

    pub fn take_one(&self) -> Seen {
        self.transport.take_one()
    }

    pub fn take_seen(&self) -> Vec<Seen> {
        self.transport.take_seen()
    }

    /// The chat service's answer to `GET /v1/certificate/auth/group`: a
    /// credential for each day of the range `path` asks for, over the
    /// account's PNI, or its salt.
    pub fn credentials(&self, account: Account, path: &str) -> Vec<u8> {
        let seconds = |name| -> u64 { query(path, name).parse().unwrap() };
        let days = (seconds("redemptionStartSeconds")
            ..=seconds("redemptionEndSeconds"))
            .step_by(SECONDS_PER_DAY as usize);
        let credentials: Vec<_> = days
            .map(|day| {
                let time = Timestamp::from_epoch_seconds(day);
                let issued = match (account.pni, account.salt) {
                    (Some(pni), _) => {
                        AuthCredentialWithPniZkcResponse::issue_credential(
                            account.aci,
                            pni,
                            time,
                            &self.zkgroup,
                            rand::random(),
                        )
                    },
                    (None, salt) => AuthCredentialWithPniZkcResponse::issue_credential_without_pni(
                        account.aci,
                        &salt.unwrap(),
                        time,
                        &self.zkgroup,
                        rand::random(),
                    ),
                };
                json!({
                    "credential":
                        BASE64_STANDARD.encode(zkgroup::serialize(&issued)),
                    "redemptionTime": day,
                })
            })
            .collect();
        serde_json::to_vec(&json!({
            "credentials": credentials,
            "callLinkAuthCredentials": [],
            "pni": account.pni.map(uuid::Uuid::from),
        }))
        .unwrap()
    }

    fn presented(&self, headers: &HeaderMap) -> Option<Presenter> {
        let basic = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
        let basic =
            BASE64_STANDARD.decode(basic.strip_prefix("Basic ")?).ok()?;
        let (params, presentation) =
            std::str::from_utf8(&basic).ok()?.split_once(':')?;
        let params: GroupPublicParams =
            zkgroup::deserialize(&unhex(params)?).ok()?;
        let presentation =
            AnyAuthCredentialPresentation::new(&unhex(presentation)?).ok()?;
        self.zkgroup
            .verify_auth_credential_presentation(
                params,
                &presentation,
                self.clock.now().into(),
            )
            .ok()?;
        Some(Presenter {
            aci: zkgroup::serialize(&presentation.get_aci_ciphertext()),
            pni: zkgroup::serialize(&presentation.get_pni_ciphertext()),
        })
    }

    fn respond(&self, request: &HttpRequest) -> Answer {
        let refuse = |status| signal(Answer::status(status));
        let Some(by) = self.presented(&request.headers) else {
            return refuse(401);
        };
        let state = self.state();
        let is_member = state.members.iter().any(|m| m.user_id == by.aci);
        let path = request.url.path();
        if let Some(from) = path.strip_prefix("/v2/groups/logs/") {
            if !is_member {
                return refuse(403);
            }
            return self.log_from(from.parse().unwrap(), &request.url, &state);
        }
        match (&request.method, path) {
            (&Method::GET, "/v2/groups/") => {
                let invited = state
                    .members_pending_profile_key
                    .iter()
                    .any(|pending| by.is(invited_id(pending)));
                if !is_member && !invited {
                    return refuse(403);
                }
                ok(&GroupResponse {
                    group_send_endorsements_response: self
                        .endorse(&state, is_member),
                    group: Some(state),
                })
            },
            // Without the link's password: for one who asked already.
            (&Method::GET, "/v2/groups/join/") => {
                let asked = state
                    .members_pending_admin_approval
                    .iter()
                    .any(|pending| pending.user_id == by.aci);
                if !asked {
                    return refuse(403);
                }
                ok(&GroupJoinInfo {
                    public_key: state.public_key,
                    title: state.title,
                    description: state.description,
                    avatar: state.avatar_url,
                    member_count: state.members.len() as u32,
                    add_from_invite_link: state
                        .access_control
                        .unwrap()
                        .add_from_invite_link,
                    version: state.version,
                    pending_admin_approval: true,
                })
            },
            (&Method::GET, "/v2/groups/joined_at_version") => {
                match state.members.iter().find(|m| m.user_id == by.aci) {
                    Some(member) => ok(&Member {
                        joined_at_version: member.joined_at_version,
                        ..Default::default()
                    }),
                    None => refuse(403),
                }
            },
            (&Method::PATCH, "/v2/groups/") => {
                let HttpBody::Bytes(body) = &request.body else {
                    return refuse(400);
                };
                self.patch(&by, Actions::decode(body.clone()).unwrap())
            },
            _ => refuse(404),
        }
    }

    fn patch(&self, by: &Presenter, mut actions: Actions) -> Answer {
        let mut state = self.state();
        if actions.version != state.version + 1 {
            return signal(Answer::status(409));
        }
        let mut gone = 0;
        for delete in &actions.delete_members {
            state
                .members
                .retain(|m| m.user_id != delete.deleted_user_id);
            gone += 1;
        }
        for delete in &actions.delete_members_pending_profile_key {
            state
                .members_pending_profile_key
                .retain(|m| invited_id(m) != delete.deleted_user_id);
            gone += 1;
        }
        for delete in &actions.delete_members_pending_admin_approval {
            state
                .members_pending_admin_approval
                .retain(|m| m.user_id != delete.deleted_user_id);
            gone += 1;
        }
        let people = |state: &Group| {
            state.members.len()
                + state.members_pending_profile_key.len()
                + state.members_pending_admin_approval.len()
        };
        if people(&state) + gone != people(&self.state()) {
            return signal(Answer::json(
                400,
                json!({"code": 400, "message": "not in the group"}),
            ));
        }
        if let Some(modify) = &actions.modify_title {
            state.title.clone_from(&modify.title);
        }
        actions.source_user_id.clone_from(&by.aci);
        actions.group_id = self.seal.0.get_group_identifier().to_vec();
        let change = self.sign(actions);
        self.log(change.clone(), |current| {
            state.version = current.version;
            *current = state.clone();
        });
        let is_member = state.members.iter().any(|m| m.user_id == by.aci);
        ok(&GroupChangeResponse {
            group_change: Some(change),
            group_send_endorsements_response: self.endorse(&state, is_member),
        })
    }

    fn log_from(&self, from: usize, url: &url::Url, state: &Group) -> Answer {
        let flag = |name| query(url.as_str(), name) == "true";
        let epoch: u32 = query(url.as_str(), "maxSupportedChangeEpoch")
            .parse()
            .unwrap();
        let log = self.log.borrow();
        let end = log.len().min(from + self.log_page.get());
        let whole = end == log.len();
        let group_changes = (from..end)
            .map(|version| {
                let mut entry = log[version].clone();
                let asked = version == from && flag("includeFirstState")
                    || version + 1 == log.len() && flag("includeLastState")
                    || entry.group_change.as_ref().unwrap().change_epoch
                        > epoch;
                if !asked {
                    entry.group_state = None;
                }
                entry
            })
            .collect();
        let answer = GroupChanges {
            group_changes,
            group_send_endorsements_response: self.endorse(state, whole),
        };
        if whole {
            return ok(&answer);
        }
        signal(Answer::body(206, answer.encode_to_vec())).with_header(
            "content-range",
            &format!("versions {from}-{}/{}", end - 1, state.version),
        )
    }

    fn endorse(&self, state: &Group, given: bool) -> Vec<u8> {
        if !given {
            return Vec::new();
        }
        let expiration = GroupSendEndorsementsResponse::default_expiration(
            self.clock.now().into(),
        );
        let keys = GroupSendDerivedKeyPair::for_expiration(
            expiration,
            self.zkgroup.get_endorsement_root_key_pair(),
        );
        zkgroup::serialize(&GroupSendEndorsementsResponse::issue(
            state
                .members
                .iter()
                .map(|m| zkgroup::deserialize(&m.user_id).unwrap()),
            &keys,
            rand::random(),
        ))
    }
}

impl Transport for GroupsServer {
    fn request(
        &self,
        request: HttpRequest,
    ) -> LocalBoxFuture<'_, Result<HttpResponse, TransportError>> {
        let scripted = self.scripted.borrow_mut().pop_front();
        self.transport
            .answer(scripted.unwrap_or_else(|| self.respond(&request)));
        self.transport.request(request)
    }

    fn websocket(
        &self,
        _request: WsConnect,
    ) -> LocalBoxFuture<'_, Result<WsUpgrade, TransportError>> {
        unreachable!("the groups server has no socket")
    }
}

/// `actions` encoded, with an action `Groups.proto` doesn't have after them: an
/// empty message in field 29, the next one free.
pub fn with_unknown_action(actions: Actions) -> Vec<u8> {
    let mut encoded = actions.encode_to_vec();
    encoded.extend([0xea, 0x01, 0x00]);
    encoded
}

/// `answer` from Signal's own servers.
pub fn signal(answer: Answer) -> Answer {
    answer.with_header("x-signal-timestamp", "1700000000000")
}

pub fn ok(message: &impl prost::Message) -> Answer {
    signal(Answer::body(200, message.encode_to_vec()))
}

pub fn invited_id(pending: &MemberPendingProfileKey) -> &[u8] {
    &pending.member.as_ref().unwrap().user_id
}

/// The value of `name` in `url`'s query.
pub fn query<'a>(url: &'a str, name: &str) -> &'a str {
    url.split_once('?')
        .unwrap()
        .1
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == name)
        .unwrap()
        .1
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    hex::decode(text).ok()
}
