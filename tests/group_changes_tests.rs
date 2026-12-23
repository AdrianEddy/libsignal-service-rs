//! Decrypting a group's changes and its state: a change someone passes on is
//! one the groups server signed for the group, or none; every kind of action
//! reads, by whoever made it; and an invitation or a ban nobody can read costs
//! the group nothing.

mod common;

use std::rc::Rc;

use libsignal_service::{
    groups_v2::{
        AccessRequired, GroupChange, GroupChangeResponse, GroupChanges,
        GroupDecodingError, GroupOperations, GroupsManager, Role,
        MAX_SUPPORTED_CHANGE_EPOCH,
    },
    prelude::ProtobufMessage as _,
    proto::{
        self, access_control::AccessRequired as WireAccess,
        group_attribute_blob::Content as Blob, group_change::actions::*,
        group_change::Actions, member::Role as WireRole, GroupContextV2,
        MemberBanned,
    },
    protocol::{Aci, Pni, ServiceId},
    zkgroup::{
        self,
        groups::{GroupMasterKey, GroupSecretParams},
    },
};
use uuid::Uuid;

use common::{groups::*, *};

fn aci(first: u8) -> Aci {
    Aci::from(Uuid::from_u128(u128::from(first) << 120))
}

fn pni() -> Pni {
    Pni::from(Uuid::from_u128(0x9e << 120))
}

/// Ann's group at the server, and how its members read it.
struct Group {
    server: Rc<GroupsServer>,
    operations: GroupOperations,
}

const ANN: u8 = 0xa1;

impl Group {
    fn new() -> Self {
        let server = GroupsServer::new(aci(ANN));
        let operations = GroupOperations::new(server.seal.0);
        Self { server, operations }
    }

    fn seal(&self) -> Seal {
        self.server.seal
    }

    /// `actions` as Ann's, in version 5, by a server that names the group.
    fn change(&self, actions: Actions) -> proto::GroupChange {
        self.server.sign(Actions {
            source_user_id: self.seal().id(aci(ANN)),
            group_id: self.seal().0.get_group_identifier().to_vec(),
            version: 5,
            ..actions
        })
    }

    fn read(
        &self,
        change: &proto::GroupChange,
    ) -> Result<GroupChanges, GroupDecodingError> {
        self.operations
            .decrypt_group_change(change, &self.server.public_params())
    }
}

fn title(seal: &Seal, title: &str) -> Option<ModifyTitleAction> {
    Some(ModifyTitleAction {
        title: seal.blob(Blob::Title(title.into())),
    })
}

/// A change anyone could have made up passes only with the groups server's
/// signature over it, for the group it is read for, and with nothing in it
/// this crate may not know.
#[test]
fn notary_signature_rejected_when_forged() {
    let group = Group::new();
    let seal = group.seal();
    let rename = || Actions {
        modify_title: title(&seal, "Sea"),
        ..Default::default()
    };
    let signed = group.change(rename());
    assert_eq!(group.read(&signed).unwrap().version, 5);

    let mut unsigned = signed.clone();
    unsigned.server_signature.clear();
    let mut damaged = signed.clone();
    damaged.server_signature[63] ^= 1;
    let mut altered = signed.clone();
    altered.actions = group.change(rename()).actions;
    for forged in [unsigned, damaged, altered] {
        let refused = group.read(&forged);
        assert!(
            matches!(refused, Err(GroupDecodingError::InvalidChangeSignature)),
            "{refused:?}"
        );
    }

    // Signed, but for another group, or for one it doesn't name.
    for group_id in [vec![0x11; 32], vec![]] {
        let other = group.server.sign(Actions {
            source_user_id: seal.id(aci(ANN)),
            group_id,
            version: 5,
            ..rename()
        });
        let refused = group.read(&other);
        assert!(
            matches!(refused, Err(GroupDecodingError::ChangeOfAnotherGroup)),
            "{refused:?}"
        );
    }

    let mut newer = signed.clone();
    newer.change_epoch = MAX_SUPPORTED_CHANGE_EPOCH + 1;
    let refused = group.read(&newer);
    assert!(
        matches!(refused, Err(GroupDecodingError::UnsupportedChangeEpoch(8))),
        "{refused:?}"
    );
    // Nobody signs the epoch: a newer change whose epoch was lowered shows by
    // what it holds.
    let actions = Actions::decode(&signed.actions[..]).unwrap();
    let lowered = group.server.sign_encoded(with_unknown_action(actions));
    let refused = group.read(&lowered);
    assert!(
        matches!(refused, Err(GroupDecodingError::UnsupportedChangeEpoch(0))),
        "{refused:?}"
    );

    // As a message brings one.
    let manager = GroupsManager::new(
        ACI.into(),
        None,
        group.server.push_service(),
        group.server.public_params(),
        group.server.clock.clone(),
    );
    let mut context = GroupContextV2 {
        master_key: Some(MASTER_KEY.to_vec()),
        revision: Some(5),
        group_change: Some(signed.encode_to_vec()),
    };
    let read = manager.decrypt_group_context(&context).unwrap().unwrap();
    assert_eq!(read.version, 5);
    // For the group of another master key, and for none's.
    context.master_key = Some(vec![0x11; 32]);
    assert!(manager.decrypt_group_context(&context).is_err());
    for len in [0, 31, 33] {
        context.master_key = Some(vec![0x11; len]);
        let refused = manager.decrypt_group_context(&context);
        assert!(
            matches!(refused, Err(GroupDecodingError::WrongBlob)),
            "{len}: {refused:?}"
        );
    }
    context.master_key = Some(MASTER_KEY.to_vec());
    let forged = proto::GroupChange {
        server_signature: vec![0; 64],
        ..signed
    };
    context.group_change = Some(forged.encode_to_vec());
    let refused = manager.decrypt_group_context(&context);
    assert!(
        matches!(refused, Err(GroupDecodingError::InvalidChangeSignature)),
        "{refused:?}"
    );
    context.group_change = None;
    assert!(manager.decrypt_group_context(&context).unwrap().is_none());
}

/// Every action of `Groups.proto` reads as what it does, in the order to apply
/// them in.
#[test]
fn every_action_reads() {
    let group = Group::new();
    let seal = group.seal();
    let id = |first| seal.id(aci(first));
    let key = |first| seal.profile_key(aci(first));
    let member = |first| seal.member(aci(first), WireRole::Default);
    let access = WireAccess::Administrator.into();
    let actions = Actions {
        add_members: vec![AddMemberAction {
            added: Some(proto::Member {
                label_string: seal.text(b"Cook"),
                ..member(1)
            }),
            join_from_invite_link: true,
        }],
        delete_members: vec![DeleteMemberAction {
            deleted_user_id: id(2),
        }],
        modify_member_roles: vec![ModifyMemberRoleAction {
            user_id: id(3),
            role: WireRole::Administrator.into(),
        }],
        // The presentation beside the ids is one of a version this crate
        // doesn't know.
        modify_member_profile_keys: vec![ModifyMemberProfileKeyAction {
            presentation: vec![0xff],
            user_id: id(4),
            profile_key: key(4),
        }],
        add_members_pending_profile_key: vec![
            AddMemberPendingProfileKeyAction {
                added: Some(seal.invited(pni(), aci(ANN))),
            },
        ],
        delete_members_pending_profile_key: vec![
            DeleteMemberPendingProfileKeyAction {
                deleted_user_id: seal.id(pni()),
            },
        ],
        promote_members_pending_profile_key: vec![
            PromoteMemberPendingProfileKeyAction {
                presentation: vec![0xff],
                user_id: id(5),
                profile_key: key(5),
            },
        ],
        modify_title: title(&seal, " Sea\n"),
        modify_avatar: Some(ModifyAvatarAction {
            avatar: "groups/key".into(),
        }),
        modify_disappearing_message_timer: Some(
            ModifyDisappearingMessageTimerAction {
                timer: seal.blob(Blob::DisappearingMessagesDuration(60)),
            },
        ),
        modify_attributes_access: Some(ModifyAttributesAccessControlAction {
            attributes_access: access,
        }),
        modify_member_access: Some(ModifyMembersAccessControlAction {
            members_access: access,
        }),
        modify_add_from_invite_link_access: Some(
            ModifyAddFromInviteLinkAccessControlAction {
                add_from_invite_link_access: access,
            },
        ),
        add_members_pending_admin_approval: vec![
            AddMemberPendingAdminApprovalAction {
                added: Some(seal.requesting(aci(6))),
            },
        ],
        delete_members_pending_admin_approval: vec![
            DeleteMemberPendingAdminApprovalAction {
                deleted_user_id: id(7),
            },
        ],
        promote_members_pending_admin_approval: vec![
            PromoteMemberPendingAdminApprovalAction {
                user_id: id(8),
                role: WireRole::Default.into(),
            },
        ],
        modify_invite_link_password: Some(ModifyInviteLinkPasswordAction {
            invite_link_password: b"password".to_vec(),
        }),
        modify_description: Some(ModifyDescriptionAction {
            description: seal.blob(Blob::DescriptionText(" About ".into())),
        }),
        modify_announcements_only: Some(ModifyAnnouncementsOnlyAction {
            announcements_only: true,
        }),
        add_members_banned: vec![AddMemberBannedAction {
            added: Some(MemberBanned {
                user_id: id(9),
                timestamp: 9,
            }),
        }],
        delete_members_banned: vec![DeleteMemberBannedAction {
            deleted_user_id: id(10),
        }],
        promote_members_pending_pni_aci_profile_key: vec![
            PromoteMemberPendingPniAciProfileKeyAction {
                presentation: vec![0xff],
                user_id: id(11),
                pni: seal.id(pni()),
                profile_key: key(11),
            },
        ],
        modify_member_labels: vec![ModifyMemberLabelAction {
            user_id: id(12),
            label_emoji: seal.text("🌊".as_bytes()),
            label_string: seal.text(b"Captain"),
        }],
        modify_member_label_access: Some(
            ModifyMemberLabelAccessControlAction {
                member_label_access: access,
            },
        ),
        terminate_group: Some(TerminateGroupAction {}),
        // The rest is `change`'s.
        source_user_id: vec![],
        group_id: vec![],
        version: 0,
    };
    let mut change = group.change(actions);
    change.change_epoch = MAX_SUPPORTED_CHANGE_EPOCH;
    let read = group.read(&change).unwrap();
    assert_eq!((read.version, read.change_epoch), (5, 7));
    assert_eq!(read.group_id, seal.0.get_group_identifier());

    let mut changes = read.changes.into_iter();
    let mut next = || changes.next().unwrap();
    let admin = AccessRequired::Administrator;
    // In `GroupChange`'s terms, each its own arm, so none is mixed up.
    assert!(matches!(next(), GroupChange::NewMember {
        member, joined_from_invite_link: true,
    } if member.aci == aci(1)
        && member.joined_at_version == 5
        && member.label.as_deref() == Some("Cook")
        && member.profile_key.bytes == profile_key(aci(1)).bytes));
    assert!(matches!(next(), GroupChange::DeleteMember(m) if m == aci(2)));
    assert!(matches!(next(), GroupChange::ModifyMemberRole {
        aci: m, role: Role::Administrator,
    } if m == aci(3)));
    assert!(matches!(next(), GroupChange::ModifyMemberProfileKey {
        aci: m, profile_key: key,
    } if m == aci(4) && key.bytes == profile_key(m).bytes));
    assert!(matches!(next(), GroupChange::NewPendingMember(m)
        if m.address == pni() && m.added_by_aci == aci(ANN)));
    assert!(matches!(next(), GroupChange::DeletePendingMember(m)
        if m == pni()));
    assert!(matches!(next(), GroupChange::PromotePendingMember {
        aci: m, profile_key: key,
    } if m == aci(5) && key.bytes == profile_key(m).bytes));
    assert!(matches!(next(), GroupChange::Title(t) if t == "Sea"));
    assert!(matches!(next(), GroupChange::Avatar(a) if a == "groups/key"));
    assert!(matches!(next(), GroupChange::Timer(Some(t))
        if t.duration == 60));
    assert!(matches!(next(), GroupChange::AttributeAccess(a) if a == admin));
    assert!(matches!(next(), GroupChange::Description(Some(d))
        if d == "About"));
    assert!(matches!(next(), GroupChange::MemberAccess(a) if a == admin));
    assert!(matches!(next(), GroupChange::AddBannedMember(m)
        if m.user_id == aci(9) && m.timestamp == 9));
    assert!(matches!(next(), GroupChange::DeleteBannedMember(m)
        if m == aci(10)));
    assert!(matches!(
        next(),
        GroupChange::PromotePendingPniAciMemberProfileKey(m)
            if m.aci == aci(11) && m.pni == pni()
    ));
    assert!(matches!(next(), GroupChange::InviteLinkAccess(a) if a == admin));
    assert!(matches!(next(), GroupChange::NewRequestingMember(m)
        if m.aci == aci(6)));
    assert!(matches!(next(), GroupChange::DeleteRequestingMember(m)
        if m == aci(7)));
    assert!(matches!(next(), GroupChange::PromoteRequestingMember {
        aci: m, role: Role::Default,
    } if m == aci(8)));
    assert!(matches!(next(), GroupChange::InviteLinkPassword(p)
        if p == b"password"));
    assert!(matches!(next(), GroupChange::AnnouncementOnly(true)));
    assert!(matches!(next(), GroupChange::MemberLabel {
        aci: m, label_emoji, label_string,
    } if m == aci(12)
        && label_emoji.as_deref() == Some("🌊")
        && label_string.as_deref() == Some("Captain")));
    assert!(matches!(next(), GroupChange::MemberLabelAccess(a)
        if a == admin));
    assert!(matches!(next(), GroupChange::TerminateGroup));
    assert!(changes.next().is_none());
}

/// The server names a PNI for some who act as their ACI, and as Android reads
/// it, the change is the ACI's, or nobody's known.
#[test]
fn a_change_a_pni_made() {
    let group = Group::new();
    let seal = group.seal();
    let by_pni = |actions: Actions| {
        let change = group.server.sign(Actions {
            source_user_id: seal.id(pni()),
            group_id: seal.0.get_group_identifier().to_vec(),
            version: 5,
            ..actions
        });
        group.read(&change).unwrap().editor
    };
    let decline = Actions {
        delete_members_pending_profile_key: vec![
            DeleteMemberPendingProfileKeyAction {
                deleted_user_id: seal.id(pni()),
            },
        ],
        ..Default::default()
    };
    assert_eq!(by_pni(decline), Some(pni().into()), "it declined");

    let accept = Actions {
        promote_members_pending_pni_aci_profile_key: vec![
            PromoteMemberPendingPniAciProfileKeyAction {
                user_id: seal.id(aci(1)),
                pni: seal.id(pni()),
                profile_key: seal.profile_key(aci(1)),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    assert_eq!(by_pni(accept), Some(aci(1).into()), "it accepted");

    let add = |join_from_invite_link| Actions {
        add_members: vec![AddMemberAction {
            added: Some(seal.member(aci(1), WireRole::Default)),
            join_from_invite_link,
        }],
        ..Default::default()
    };
    assert_eq!(by_pni(add(true)), Some(aci(1).into()), "it joined");
    assert_eq!(by_pni(add(false)), None);
    let rename = Actions {
        modify_title: title(&seal, "Sea"),
        ..Default::default()
    };
    assert_eq!(by_pni(rename), None);
}

/// Three ids, of which only the second, `aci(2)`'s, decrypts in the group: the
/// first is one of another group's, and the last none at all.
fn ids_but_one_unreadable(seal: &Seal) -> [Vec<u8>; 3] {
    let elsewhere = Seal(GroupSecretParams::derive_from_master_key(
        GroupMasterKey::new([0x11; 32]),
    ));
    [elsewhere.id(aci(1)), seal.id(aci(2)), b"junk".to_vec()]
}

/// Any member can invite an id that nobody can decrypt: it is left out of the
/// change and of the state, which read without it.
#[test]
fn an_unreadable_invitation_is_left_out() {
    let group = Group::new();
    let seal = group.seal();
    let invitations = ids_but_one_unreadable(&seal).map(|id| {
        let mut invited = seal.invited(aci(1), aci(ANN));
        invited.member.as_mut().unwrap().user_id = id;
        invited
    });
    let change = group.change(Actions {
        add_members_pending_profile_key: invitations
            .iter()
            .map(|added| AddMemberPendingProfileKeyAction {
                added: Some(added.clone()),
            })
            .collect(),
        delete_members_pending_profile_key: invitations
            .iter()
            .map(|added| DeleteMemberPendingProfileKeyAction {
                deleted_user_id: invited_id(added).to_vec(),
            })
            .collect(),
        ..Default::default()
    });
    let changes = group.read(&change).unwrap().changes;
    assert!(
        matches!(
            &changes[..],
            [GroupChange::NewPendingMember(new), GroupChange::DeletePendingMember(gone)]
                if new.address == aci(2) && *gone == aci(2)
        ),
        "{changes:?}"
    );

    group
        .server
        .edit(|state| state.members_pending_profile_key = invitations.to_vec());
    let state = group
        .operations
        .decrypt_group(group.server.state())
        .unwrap();
    let invited: Vec<_> = state
        .members_pending_profile_key
        .iter()
        .map(|member| member.address)
        .collect();
    assert_eq!(invited, [ServiceId::from(aci(2))]);
}

/// An admin can ban an id that nobody can decrypt, and lift the ban: neither
/// costs the group its state or the change, which has the rest of it.
#[test]
fn an_unreadable_ban_is_left_out() {
    let group = Group::new();
    let seal = group.seal();
    let bans = ids_but_one_unreadable(&seal).map(|user_id| MemberBanned {
        user_id,
        timestamp: 9,
    });
    let change = group.change(Actions {
        delete_members: vec![DeleteMemberAction {
            deleted_user_id: seal.id(aci(3)),
        }],
        add_members_banned: bans
            .iter()
            .map(|added| AddMemberBannedAction {
                added: Some(added.clone()),
            })
            .collect(),
        delete_members_banned: bans
            .iter()
            .map(|added| DeleteMemberBannedAction {
                deleted_user_id: added.user_id.clone(),
            })
            .collect(),
        ..Default::default()
    });
    let changes = group.read(&change).unwrap().changes;
    assert!(
        matches!(
            &changes[..],
            [
                GroupChange::DeleteMember(removed),
                GroupChange::AddBannedMember(banned),
                GroupChange::DeleteBannedMember(lifted),
            ] if *removed == aci(3)
                && banned.user_id == aci(2)
                && *lifted == aci(2)
        ),
        "{changes:?}"
    );

    group
        .server
        .edit(|state| state.members_banned = bans.to_vec());
    let state = group
        .operations
        .decrypt_group(group.server.state())
        .unwrap();
    let banned: Vec<_> = state
        .members_banned
        .iter()
        .map(|member| (member.user_id, member.timestamp))
        .collect();
    assert_eq!(banned, [(ServiceId::from(aci(2)), 9)]);
}

/// Two states are equal only if everything about everyone in them is: a caller
/// that checks what it made of a change against the server's state sees a role
/// that is wrong.
#[test]
fn states_that_differ_in_a_persons_detail_are_unequal() {
    let group = Group::new();
    let seal = group.seal();
    group.server.edit(|state| {
        state.members_pending_admin_approval = vec![seal.requesting(aci(1))];
        state.members_banned = vec![MemberBanned {
            user_id: seal.id(aci(2)),
            timestamp: 9,
        }];
    });
    let read = |state| group.operations.decrypt_group(state).unwrap();
    let state = read(group.server.state());
    assert_eq!(state, read(group.server.state()));

    type Edit = fn(&Seal, &mut proto::Group);
    let edits: [(&str, Edit); 7] = [
        ("a member's role", |_, group| {
            group.members[0].role = WireRole::Default.into()
        }),
        ("a member's profile key", |seal, group| {
            let key = seal.0.encrypt_profile_key(profile_key(aci(9)), aci(ANN));
            group.members[0].profile_key = zkgroup::serialize(&key)
        }),
        ("a member's joined version", |_, group| {
            group.members[0].joined_at_version = 4
        }),
        ("a member's label", |seal, group| {
            group.members[0].label_string = seal.text(b"Cook")
        }),
        ("a member's label's emoji", |seal, group| {
            group.members[0].label_emoji = seal.text("🌊".as_bytes())
        }),
        ("a request's time", |_, group| {
            group.members_pending_admin_approval[0].timestamp += 1
        }),
        ("a ban's time", |_, group| {
            group.members_banned[0].timestamp += 1
        }),
    ];
    for (what, edit) in edits {
        let mut edited = group.server.state();
        edit(&seal, &mut edited);
        assert_ne!(state, read(edited), "{what}");
    }
}

/// An action that adds nobody is no change this crate can apply.
#[test]
fn an_addition_of_nobody_is_an_error() {
    let group = Group::new();
    for actions in [
        Actions {
            add_members: vec![AddMemberAction::default()],
            ..Default::default()
        },
        Actions {
            add_members_pending_profile_key: vec![
                AddMemberPendingProfileKeyAction::default(),
            ],
            ..Default::default()
        },
        Actions {
            add_members_pending_admin_approval: vec![
                AddMemberPendingAdminApprovalAction::default(),
            ],
            ..Default::default()
        },
        Actions {
            add_members_banned: vec![AddMemberBannedAction::default()],
            ..Default::default()
        },
    ] {
        let read = group.read(&group.change(actions));
        assert!(
            matches!(read, Err(GroupDecodingError::WrongBlob)),
            "{read:?}"
        );
    }
}

/// The password of the invite link lets anyone who has the master key too
/// into the group: no `Debug` prints it, that of the change as the server
/// signed it neither.
#[test]
fn debug_prints_no_link_password() {
    let group = Group::new();
    let password = b"a password".to_vec();
    group
        .server
        .edit(|state| state.invite_link_password = password.clone());
    let state = group
        .operations
        .decrypt_group(group.server.state())
        .unwrap();
    assert_eq!(state.invite_link_password, password);
    let change = group.change(Actions {
        modify_invite_link_password: Some(ModifyInviteLinkPasswordAction {
            invite_link_password: password.clone(),
        }),
        ..Default::default()
    });
    let changes = group.read(&change).unwrap();
    let changed = GroupChangeResponse {
        signed_change: change,
        changes,
        endorsements: None,
    };
    // Without the brackets: the signed change has it amid its other bytes.
    let password = format!("{password:?}");
    let password = password.trim_matches(['[', ']']);
    assert!(!format!("{state:?}").contains(password));
    assert!(!format!("{changed:?}").contains(password));
}
