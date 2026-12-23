use std::{convert::TryFrom, convert::TryInto};

use libsignal_protocol::{Aci, Pni, ServiceId};
use serde::{Deserialize, Serialize};
use zkgroup::{
    groups::GroupSendEndorsementsResponse,
    profiles::{ExpiringProfileKeyCredential, ProfileKey},
};

use crate::sender::GroupV2Id;

use super::GroupDecodingError;

/// A candidate member for group creation/modification.
///
/// If credential is Some, member will be added with a presentation.
/// If credential is None, member will be added as pending (invite).
#[derive(Clone)]
pub struct GroupMemberCandidate {
    pub service_id: ServiceId,
    pub credential: Option<ExpiringProfileKeyCredential>,
}

impl std::fmt::Debug for GroupMemberCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupCandidate")
            .field("service_id", &self.service_id)
            .field(
                "credential",
                &self.credential.as_ref().map(|_| "[credential]"),
            )
            .finish()
    }
}

#[derive(Copy, Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Role {
    Unknown,
    Default,
    Administrator,
}

#[derive(derive_more::Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Member {
    #[serde(with = "aci_serde")]
    pub aci: Aci,
    pub role: Role,
    #[debug(ignore)]
    pub profile_key: ProfileKey,
    pub joined_at_version: u32,
    pub label: Option<String>,
    pub label_emoji: Option<String>,
}

mod aci_serde {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(p: &Aci, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        s.serialize_str(&p.service_id_string())
    }

    pub fn deserialize<'de, D>(d: D) -> Result<Aci, D::Error>
    where
        D: Deserializer<'de>,
    {
        // We have to go through String deserialization,
        // because Aci does not implement Deserialize (duh).
        let s = std::borrow::Cow::<str>::deserialize(d)?;
        match Aci::parse_from_service_id_string(&s) {
            Some(aci) => Ok(aci),
            None => Err(serde::de::Error::custom("Invalid ACI string")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingMember {
    pub address: ServiceId,
    pub role: Role,
    pub added_by_aci: Aci,
    pub timestamp: u64,
}

#[derive(derive_more::Debug, Clone, PartialEq)]
pub struct RequestingMember {
    pub aci: Aci,
    #[debug(ignore)]
    pub profile_key: ProfileKey,
    pub timestamp: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BannedMember {
    pub user_id: ServiceId,
    pub timestamp: u64,
}

#[derive(derive_more::Debug, Clone, PartialEq)]
pub struct PromotedMember {
    pub aci: Aci,
    pub pni: Pni,
    #[debug(ignore)]
    pub profile_key: ProfileKey,
}

#[derive(Copy, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum AccessRequired {
    Unknown,
    Any,
    Member,
    Administrator,
    Unsatisfiable,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccessControl {
    pub attributes: AccessRequired,
    pub members: AccessRequired,
    pub add_from_invite_link: AccessRequired,
    pub member_label: AccessRequired,
}

#[derive(derive_more::Debug, Clone, PartialEq)]
pub struct Group {
    pub title: String,
    pub avatar: String,
    /// `None` for off.
    pub disappearing_messages_timer: Option<Timer>,
    pub access_control: Option<AccessControl>,
    pub version: u32,
    pub members: Vec<Member>,
    /// Those invited, but for an invitation whose id doesn't decrypt.
    pub members_pending_profile_key: Vec<PendingMember>,
    pub members_pending_admin_approval: Vec<RequestingMember>,
    #[debug(ignore)]
    pub invite_link_password: Vec<u8>,
    pub description_text: Option<String>,
    pub announcements_only: bool,
    /// But for a ban whose id doesn't decrypt, which bans nobody.
    pub members_banned: Vec<BannedMember>,
    pub terminated: bool,
}

/// What the groups server applied to a group in one version.
#[derive(Debug, Clone)]
pub struct GroupChanges {
    pub group_id: GroupV2Id,
    /// Who made the change: an ACI, or the PNI that declined its invitation.
    /// `None` where the server names nobody, or a PNI for a change no PNI can
    /// make.
    pub editor: Option<ServiceId>,
    /// The group's version after the change. Everyone it makes a member, from
    /// an invitation or a request too, joined at it.
    pub version: u32,
    /// To apply in this order: a member is added before it is removed, given a
    /// role or banned, as in both official clients. An invitation or a ban
    /// whose id doesn't decrypt, new or taken back, is left out.
    pub changes: Vec<GroupChange>,
    pub change_epoch: u32,
}

/// The state of a group ([`GroupsManager::fetch_group`]).
///
/// [`GroupsManager::fetch_group`]: super::GroupsManager::fetch_group
#[derive(Debug, Clone)]
pub struct GroupResponse {
    pub group: Group,
    /// The send endorsements of its members; `None` for an account that isn't
    /// one of them.
    pub endorsements: Option<GroupSendEndorsementsResponse>,
}

/// What a group shows an account that asked to join it
/// ([`GroupsManager::fetch_join_info`]).
///
/// [`GroupsManager::fetch_join_info`]: super::GroupsManager::fetch_join_info
#[derive(Debug, Clone, PartialEq)]
pub struct GroupJoinInfo {
    pub title: String,
    pub description_text: Option<String>,
    pub avatar: String,
    pub member_count: u32,
    pub add_from_invite_link: AccessRequired,
    pub version: u32,
    /// The account's own request waits for an admin.
    pub pending_admin_approval: bool,
}

/// A change the groups server made for us ([`GroupsManager::patch_group`]).
///
/// [`GroupsManager::patch_group`]: super::GroupsManager::patch_group
#[derive(derive_more::Debug, Clone)]
pub struct GroupChangeResponse {
    /// The change as the server signed it. Encoded, it is the `group_change`
    /// of the [`GroupContextV2`](crate::proto::GroupContextV2) that tells the
    /// other members, who check the signature. `Debug` leaves it out: an
    /// invite link's new password is in it unencrypted.
    #[debug(ignore)]
    pub signed_change: crate::proto::GroupChange,
    /// The same, decrypted, to apply here.
    pub changes: GroupChanges,
    /// The send endorsements of the members the change leaves; `None` once
    /// the account isn't one of them.
    pub endorsements: Option<GroupSendEndorsementsResponse>,
}

/// The entries of a group's log to ask for with the state they left
/// ([`GroupsManager::fetch_group_log`]).
///
/// [`GroupsManager::fetch_group_log`]: super::GroupsManager::fetch_group_log
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GroupLogStates {
    /// The page's first.
    pub first: bool,
    /// The log's last.
    pub last: bool,
}

/// A page of a group's log ([`GroupsManager::fetch_group_log`]).
///
/// [`GroupsManager::fetch_group_log`]: super::GroupsManager::fetch_group_log
#[derive(Debug, Clone)]
pub struct GroupLogPage {
    /// As the server sent them: meant to be one for each version, in their
    /// order, which nothing here checks. The caller compares each `version`
    /// with its own as it applies them; past a missing one, only a whole state
    /// ([`fetch_group`](super::GroupsManager::fetch_group)) is sure to be
    /// right.
    pub entries: Vec<GroupLogEntry>,
    /// The members' send endorsements, on the log's last page.
    pub endorsements: Option<GroupSendEndorsementsResponse>,
    /// Where the log goes on; `None` on its last page.
    pub next: Option<NextGroupLogPage>,
}

/// One version of a group: the change that led to it, the state it left, or
/// both; never neither.
#[derive(Debug, Clone)]
pub struct GroupLogEntry {
    pub version: u32,
    /// `None` also for a change this crate can't read whose state is there, as
    /// it is for one of a newer epoch than
    /// [`MAX_SUPPORTED_CHANGE_EPOCH`](super::MAX_SUPPORTED_CHANGE_EPOCH).
    pub changes: Option<GroupChanges>,
    pub state: Option<Group>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NextGroupLogPage {
    /// The version the next page starts from.
    pub from: u32,
    /// The group's version when the page was made.
    pub current_version: u32,
}

#[derive(derive_more::Debug, Clone)]
pub enum GroupChange {
    NewMember {
        member: Member,
        /// It joined by the group's invite link; nobody added it.
        joined_from_invite_link: bool,
    },
    DeleteMember(Aci),
    ModifyMemberRole {
        aci: Aci,
        role: Role,
    },
    ModifyMemberProfileKey {
        aci: Aci,
        #[debug(ignore)]
        profile_key: ProfileKey,
    },
    NewPendingMember(PendingMember),
    DeletePendingMember(ServiceId),
    PromotePendingMember {
        aci: Aci,
        #[debug(ignore)]
        profile_key: ProfileKey,
    },
    Title(String),
    Avatar(String),
    /// `None` for off.
    Timer(Option<Timer>),
    AttributeAccess(AccessRequired),
    MemberAccess(AccessRequired),
    InviteLinkAccess(AccessRequired),
    NewRequestingMember(RequestingMember),
    DeleteRequestingMember(Aci),
    PromoteRequestingMember {
        aci: Aci,
        role: Role,
    },
    InviteLinkPassword(#[debug(ignore)] Vec<u8>),
    Description(Option<String>),
    AnnouncementOnly(bool),
    AddBannedMember(BannedMember),
    DeleteBannedMember(ServiceId),
    PromotePendingPniAciMemberProfileKey(PromotedMember),
    MemberLabel {
        aci: Aci,
        label_emoji: Option<String>,
        label_string: Option<String>,
    },
    MemberLabelAccess(AccessRequired),
    TerminateGroup,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Timer {
    pub duration: u32,
}

// Conversion from and to protobuf definitions

impl TryFrom<i32> for Role {
    type Error = GroupDecodingError;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        use crate::proto::member::Role as ProtoRole;
        match crate::proto::member::Role::try_from(value) {
            Ok(ProtoRole::Unknown) => Ok(Role::Unknown),
            Ok(ProtoRole::Default) => Ok(Role::Default),
            Ok(ProtoRole::Administrator) => Ok(Role::Administrator),
            Err(_e) => Err(GroupDecodingError::WrongEnumValue),
        }
    }
}

impl From<Role> for i32 {
    fn from(val: Role) -> Self {
        use crate::proto::member::Role::*;
        match val {
            Role::Unknown => Unknown,
            Role::Default => Default,
            Role::Administrator => Administrator,
        }
        .into()
    }
}

impl TryFrom<i32> for AccessRequired {
    type Error = GroupDecodingError;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        use crate::proto::access_control::AccessRequired as ProtoAccessRequired;
        match crate::proto::access_control::AccessRequired::try_from(value) {
            Ok(ProtoAccessRequired::Unknown) => Ok(AccessRequired::Unknown),
            Ok(ProtoAccessRequired::Any) => Ok(AccessRequired::Any),
            Ok(ProtoAccessRequired::Member) => Ok(AccessRequired::Member),
            Ok(ProtoAccessRequired::Administrator) => {
                Ok(AccessRequired::Administrator)
            },
            Ok(ProtoAccessRequired::Unsatisfiable) => {
                Ok(AccessRequired::Unsatisfiable)
            },
            Err(_e) => Err(GroupDecodingError::WrongEnumValue),
        }
    }
}

impl From<AccessRequired> for i32 {
    fn from(val: AccessRequired) -> Self {
        use crate::proto::access_control::AccessRequired::*;
        match val {
            AccessRequired::Unknown => Unknown,
            AccessRequired::Any => Any,
            AccessRequired::Member => Member,
            AccessRequired::Administrator => Administrator,
            AccessRequired::Unsatisfiable => Unsatisfiable,
        }
        .into()
    }
}

impl TryFrom<crate::proto::AccessControl> for AccessControl {
    type Error = GroupDecodingError;

    fn try_from(
        value: crate::proto::AccessControl,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            attributes: value.attributes.try_into()?,
            members: value.members.try_into()?,
            add_from_invite_link: value.add_from_invite_link.try_into()?,
            member_label: value.member_label.try_into()?,
        })
    }
}
