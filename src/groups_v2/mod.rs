//! Everything needed to support [Signal Groups v2](https://signal.org/blog/new-groups/)
mod credentials;
mod manager;
mod model;
mod operations;
pub mod utils;

pub use credentials::GroupCredentials;
pub use manager::{GroupRefusal, GroupsManager};
pub use model::{
    AccessControl, AccessRequired, Group, GroupChange, GroupChangeResponse,
    GroupChanges, GroupJoinInfo, GroupLogEntry, GroupLogPage, GroupLogStates,
    GroupMemberCandidate, GroupResponse, Member, NextGroupLogPage,
    PendingMember, RequestingMember, Role, Timer,
};
pub use operations::{
    GroupDecodingError, GroupOperations, GroupTitleTooLong,
    MAX_ENCRYPTED_TITLE_LEN, MAX_SUPPORTED_CHANGE_EPOCH,
};
