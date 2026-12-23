use std::{collections::BTreeMap, fmt, time::SystemTime};

use zkgroup::{
    auth::AuthCredentialWithPni, Timestamp, ZkGroupDeserializationFailure,
    SECONDS_PER_DAY,
};

use crate::push_service::ServiceError;

/// The account's auth credentials for the groups server, one for each day,
/// received and verified by [`GroupsManager::fetch_credentials`].
///
/// The caller keeps them, [serialized](Self::serialize) across restarts, and
/// passes them to each request: no request fetches them by itself. Whoever has
/// them and a group's master key acts as the account in that group.
///
/// They are bound to the PNI the account had when they were fetched, if any:
/// after a change of number, throw them away and fetch new ones, or the groups
/// server goes on taking the account for its old PNI.
///
/// [`GroupsManager::fetch_credentials`]: super::GroupsManager::fetch_credentials
#[derive(Clone)]
pub struct GroupCredentials {
    /// By the start of their day, in seconds since the epoch.
    by_day: BTreeMap<u64, AuthCredentialWithPni>,
}

/// The start of `at`'s day, UTC.
pub(super) fn day_of(at: SystemTime) -> Timestamp {
    let seconds = Timestamp::from(at).epoch_seconds();
    Timestamp::from_epoch_seconds(seconds - seconds % SECONDS_PER_DAY)
}

impl GroupCredentials {
    pub(super) fn new(by_day: BTreeMap<u64, AuthCredentialWithPni>) -> Self {
        Self { by_day }
    }

    pub(super) fn at(&self, at: SystemTime) -> Option<&AuthCredentialWithPni> {
        self.by_day.get(&day_of(at).epoch_seconds())
    }

    /// Whether they hold one for `at`'s day (UTC): asked for a day some days
    /// ahead, whether it is time to fetch new ones.
    pub fn cover(&self, at: SystemTime) -> bool {
        self.at(at).is_some()
    }

    /// Their bytes, for [`deserialize`](Self::deserialize): as secret as they
    /// are.
    pub fn serialize(&self) -> Vec<u8> {
        let by_day: BTreeMap<u64, Vec<u8>> = self
            .by_day
            .iter()
            .map(|(day, credential)| (*day, zkgroup::serialize(credential)))
            .collect();
        bincode::serialize(&by_day).expect("writing to memory")
    }

    /// Those [`serialize`](Self::serialize) wrote.
    pub fn deserialize(bytes: &[u8]) -> Result<Self, ServiceError> {
        let by_day: BTreeMap<u64, Vec<u8>> = bincode::deserialize(bytes)?;
        let by_day = by_day
            .into_iter()
            .map(|(day, credential)| {
                Ok((day, AuthCredentialWithPni::new(&credential)?))
            })
            .collect::<Result<_, ZkGroupDeserializationFailure>>()?;
        Ok(Self { by_day })
    }
}

/// The days alone.
impl fmt::Debug for GroupCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupCredentials")
            .field("days", &self.by_day.keys())
            .finish_non_exhaustive()
    }
}
