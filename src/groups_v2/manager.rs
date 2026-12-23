use std::{borrow::Cow, convert::TryInto, rc::Rc};

use crate::{
    configuration::Endpoint,
    groups_v2::{
        credentials::{day_of, GroupCredentials},
        model::{
            GroupChangeResponse, GroupChanges, GroupJoinInfo, GroupLogEntry,
            GroupLogPage, GroupLogStates, GroupResponse, NextGroupLogPage,
        },
        operations::{
            GroupDecodingError, GroupOperations, MAX_SUPPORTED_CHANGE_EPOCH,
        },
    },
    prelude::{PushService, ServiceError},
    proto::{self, group_change::Actions, GroupContextV2},
    push_service::{
        HttpAuth, HttpAuthOverride, RequestBuilder, SignalServiceResponse,
    },
    transport::{Clock, HttpResponse},
    utils::BASE64_RELAXED,
    websocket::{Identified, SignalWebSocket},
};

use base64::prelude::*;
use futures::AsyncReadExt;
use http::{
    header::{CONTENT_RANGE, CONTENT_TYPE},
    Method, StatusCode,
};
use libsignal_protocol::{Aci, Pni};
use prost::Message;
use rand::{CryptoRng, Rng};
use serde::Deserialize;
use uuid::Uuid;
use zkgroup::{
    auth::{AuthCredentialWithPni, AuthCredentialWithPniResponse},
    groups::{
        GroupMasterKey, GroupSecretParams, GroupSendEndorsementsResponse,
    },
    ServerPublicParams, Timestamp, SECONDS_PER_DAY,
};

/// The longest encrypted avatar [`GroupsManager::retrieve_avatar`] takes.
const MAX_ENCRYPTED_AVATAR_LEN: u64 = 10 * 1024 * 1024;

/// Why the groups server refused a request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GroupRefusal {
    /// 400: the group's state has no place for the change, or the request is
    /// malformed. `message` is the server's own explanation.
    #[error("the groups server found the request invalid: {message:?}")]
    Invalid { message: Option<String> },
    /// 401: it didn't take the account's credential, which says nothing about
    /// the account's place in the group.
    #[error("the groups server refused the account's credential")]
    Credential,
    /// 403: the account isn't in the group, or may not do this in it.
    #[error("the groups server doesn't let the account do this")]
    Forbidden,
    /// 404: there is no such group.
    #[error("the groups server has no such group")]
    NotFound,
    /// 409: the group has moved on from the version a change was made from.
    #[error("the group has changed since the version the change is from")]
    Conflict,
    /// 423: the group was ended.
    #[error("the group was ended")]
    Terminated,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TemporalCredential {
    credential: String,
    redemption_time: u64,
}

#[derive(Deserialize)]
struct CredentialResponse {
    credentials: Vec<TemporalCredential>,
    /// The PNI they are issued over; none for an account without a phone
    /// number.
    pni: Option<Uuid>,
}

/// The account at the groups server.
///
/// Each request takes the [`GroupCredentials`] the caller keeps, and none
/// holds up another. What the server answers is decrypted as it comes, its
/// signatures unchecked: it is the server's own word, over TLS. A change from
/// anyone else goes through [`decrypt_group_context`], which checks them.
///
/// [`decrypt_group_context`]: Self::decrypt_group_context
pub struct GroupsManager {
    aci: Aci,
    auth_credential_salt: Option<[u8; 16]>,
    push_service: PushService,
    server_public_params: ServerPublicParams,
    clock: Rc<dyn Clock>,
}

impl GroupsManager {
    /// `auth_credential_salt` is the one provisioned to an account without a
    /// phone number. No request sends `push_service`'s own credentials.
    pub fn new(
        aci: Aci,
        auth_credential_salt: Option<[u8; 16]>,
        push_service: PushService,
        server_public_params: ServerPublicParams,
        clock: Rc<dyn Clock>,
    ) -> Self {
        Self {
            aci,
            auth_credential_salt,
            push_service,
            server_public_params,
            clock,
        }
    }

    /// Fetches the account's credentials for today and the seven days after
    /// it, the most the server gives at once, to replace the ones the caller
    /// keeps.
    ///
    /// They are received over the PNI the server names, as Signal-Desktop
    /// receives them, since that is the account's current one; over the auth
    /// credential salt where it names none.
    pub async fn fetch_credentials(
        &self,
        ws: &mut SignalWebSocket<Identified>,
    ) -> Result<GroupCredentials, ServiceError> {
        let now = self.clock.now();
        let today = day_of(now);
        let path = format!(
            "/v1/certificate/auth/group?redemptionStartSeconds={}&redemptionEndSeconds={}&v101=true",
            today.epoch_seconds(),
            today.add_seconds(7 * SECONDS_PER_DAY).epoch_seconds(),
        );
        let CredentialResponse { credentials, pni } = ws
            .http_request(Method::GET, path)?
            .send()
            .await?
            .service_error_for_status()
            .await?
            .json()
            .await?;
        let by_day = credentials
            .into_iter()
            .map(|issued| {
                let day = Timestamp::from_epoch_seconds(issued.redemption_time);
                let response = AuthCredentialWithPniResponse::new(
                    &BASE64_RELAXED.decode(issued.credential)?,
                )?;
                let credential =
                    self.receive(response, pni.map(Pni::from), day)?;
                Ok((issued.redemption_time, credential))
            })
            .collect::<Result<_, ServiceError>>()?;
        let credentials = GroupCredentials::new(by_day);
        if !credentials.cover(now) {
            return Err(ServiceError::InvalidFrame {
                reason: "credentials received did not contain requested day",
            });
        }
        Ok(credentials)
    }

    fn receive(
        &self,
        response: AuthCredentialWithPniResponse,
        pni: Option<Pni>,
        day: Timestamp,
    ) -> Result<AuthCredentialWithPni, ServiceError> {
        let params = &self.server_public_params;
        Ok(match (pni, &self.auth_credential_salt) {
            (Some(pni), _) => response.receive(params, self.aci, pni, day)?,
            (None, Some(salt)) => {
                response.receive_without_pni(params, self.aci, salt, day)?
            },
            (None, None) => return Err(ServiceError::NoAuthCredentialSalt),
        })
    }

    /// The groups server's `Authorization` for the group, with today's
    /// credential: `hex(group public params):hex(presentation)`.
    pub fn get_authorization_for_today<R: Rng + CryptoRng>(
        &self,
        csprng: &mut R,
        credentials: &GroupCredentials,
        group_secret_params: &GroupSecretParams,
    ) -> Result<HttpAuth, ServiceError> {
        let credential = credentials
            .at(self.clock.now())
            .ok_or(ServiceError::NoGroupCredentialForToday)?;
        let presentation = credential.present(
            &self.server_public_params,
            group_secret_params,
            csprng.random(),
        );
        Ok(HttpAuth {
            username: hex::encode(zkgroup::serialize(
                &group_secret_params.get_public_params(),
            )),
            password: hex::encode(zkgroup::serialize(&presentation)),
        })
    }

    fn request<R: Rng + CryptoRng>(
        &self,
        csprng: &mut R,
        credentials: &GroupCredentials,
        group_secret_params: &GroupSecretParams,
        method: Method,
        path: impl Into<Cow<'static, str>>,
    ) -> Result<RequestBuilder<'_>, ServiceError> {
        let authorization = self.get_authorization_for_today(
            csprng,
            credentials,
            group_secret_params,
        )?;
        self.push_service.request(
            method,
            Endpoint::storage(path),
            HttpAuthOverride::Identified(authorization),
        )
    }

    /// The group's state, for a member or someone invited.
    pub async fn fetch_group<R: Rng + CryptoRng>(
        &self,
        csprng: &mut R,
        credentials: &GroupCredentials,
        master_key: GroupMasterKey,
    ) -> Result<GroupResponse, ServiceError> {
        let params = GroupSecretParams::derive_from_master_key(master_key);
        let proto::GroupResponse {
            group,
            group_send_endorsements_response,
        } = self
            .request(csprng, credentials, &params, Method::GET, "/v2/groups/")?
            .send()
            .await?
            .service_error_for_status_with(refusals)
            .await?
            .protobuf()
            .await?;
        let group = group.ok_or(ServiceError::InvalidFrame {
            reason: "a group's answer without the group",
        })?;
        Ok(GroupResponse {
            group: GroupOperations::new(params).decrypt_group(group)?,
            endorsements: endorsements(&group_send_endorsements_response),
        })
    }

    /// What the group shows an account whose request to join it waits for an
    /// admin, to whom its state and its log are [`GroupRefusal::Forbidden`]:
    /// among the rest the version to take the request back from, since nobody
    /// tells such an account of the group's changes. `Forbidden` here too for
    /// one that isn't asking, or no longer is.
    pub async fn fetch_join_info<R: Rng + CryptoRng>(
        &self,
        csprng: &mut R,
        credentials: &GroupCredentials,
        master_key: GroupMasterKey,
    ) -> Result<GroupJoinInfo, ServiceError> {
        let params = GroupSecretParams::derive_from_master_key(master_key);
        let info: proto::GroupJoinInfo = self
            .request(
                csprng,
                credentials,
                &params,
                Method::GET,
                // The invite link's password could follow, which one that
                // asked already doesn't need.
                "/v2/groups/join/",
            )?
            .send()
            .await?
            .service_error_for_status_with(refusals)
            .await?
            .protobuf()
            .await?;
        Ok(GroupOperations::new(params).decrypt_join_info(info)?)
    }

    /// Changes the group from its version `version` to the next, by
    /// `actions`, whose own version is set here ([`GroupOperations`]' builders
    /// make them).
    ///
    /// A group that has moved on from `version` is a
    /// [`GroupRefusal::Conflict`]: the caller applies what it missed, builds
    /// the actions again and retries. One whose request to join waits, and who
    /// takes it back, learns the version from
    /// [`fetch_join_info`](Self::fetch_join_info).
    ///
    /// Only a [`GroupRefusal`] says that this request changed nothing. Any
    /// other error may follow a change that was made, whose answer was lost or
    /// doesn't read: before reporting a failure or trying again, look at the
    /// group, with [`fetch_group`](Self::fetch_group), or `fetch_join_info`
    /// for a request to join. Both are `Forbidden` to an account that is out.
    pub async fn patch_group<R: Rng + CryptoRng>(
        &self,
        csprng: &mut R,
        credentials: &GroupCredentials,
        master_key: GroupMasterKey,
        version: u32,
        actions: Actions,
    ) -> Result<GroupChangeResponse, ServiceError> {
        let params = GroupSecretParams::derive_from_master_key(master_key);
        let actions = Actions {
            version: version.saturating_add(1),
            ..actions
        };
        let proto::GroupChangeResponse {
            group_change,
            group_send_endorsements_response,
        } = self
            .request(
                csprng,
                credentials,
                &params,
                Method::PATCH,
                "/v2/groups/",
            )?
            .header(CONTENT_TYPE, "application/x-protobuf")
            .body(actions.encode_to_vec())
            .send()
            .await?
            .service_error_for_status_with(refusals)
            .await?
            .protobuf()
            .await?;
        let signed_change = group_change.ok_or(ServiceError::InvalidFrame {
            reason: "a group change's answer without the change",
        })?;
        let changes = GroupOperations::new(params)
            .decrypt_trusted_group_change(&signed_change)?;
        if changes.version != actions.version {
            return Err(ServiceError::InvalidFrame {
                reason: "a group change's answer of another version",
            });
        }
        Ok(GroupChangeResponse {
            signed_change,
            changes,
            endorsements: endorsements(&group_send_endorsements_response),
        })
    }

    /// A page of the group's log from version `from` on, `from` included and
    /// no earlier than the one the account joined at
    /// ([`fetch_joined_at_version`](Self::fetch_joined_at_version)), or it is
    /// [`GroupRefusal::Forbidden`]. The page's first entry has its state if
    /// `states.first`, the log's last one if `states.last`. An entry whose
    /// change is of a newer epoch than this crate reads always has it.
    pub async fn fetch_group_log<R: Rng + CryptoRng>(
        &self,
        csprng: &mut R,
        credentials: &GroupCredentials,
        master_key: GroupMasterKey,
        from: u32,
        states: GroupLogStates,
    ) -> Result<GroupLogPage, ServiceError> {
        let params = GroupSecretParams::derive_from_master_key(master_key);
        let path = format!(
            "/v2/groups/logs/{from}?includeFirstState={}&includeLastState={}&maxSupportedChangeEpoch={MAX_SUPPORTED_CHANGE_EPOCH}",
            states.first, states.last,
        );
        let response = self
            .request(csprng, credentials, &params, Method::GET, path)?
            // When the endorsements we hold expire: we hold none, so the last
            // page brings them.
            .header("Cached-Send-Endorsements", "0")
            .send()
            .await?;
        // 206: the log goes on past this page.
        let (response, next) = if response.status == StatusCode::PARTIAL_CONTENT
        {
            let next = next_page(&response, from)?;
            (response, Some(next))
        } else {
            let response =
                response.service_error_for_status_with(refusals).await?;
            (response, None)
        };
        let proto::GroupChanges {
            group_changes,
            group_send_endorsements_response,
        } = response.protobuf().await?;
        let operations = GroupOperations::new(params);
        Ok(GroupLogPage {
            entries: group_changes
                .into_iter()
                .map(|entry| log_entry(&operations, entry))
                .collect::<Result<_, _>>()?,
            endorsements: endorsements(&group_send_endorsements_response),
            next,
        })
    }

    /// The version the account joined the group at, the first its log can be
    /// read from.
    pub async fn fetch_joined_at_version<R: Rng + CryptoRng>(
        &self,
        csprng: &mut R,
        credentials: &GroupCredentials,
        master_key: GroupMasterKey,
    ) -> Result<u32, ServiceError> {
        let params = GroupSecretParams::derive_from_master_key(master_key);
        let member: proto::Member = self
            .request(
                csprng,
                credentials,
                &params,
                Method::GET,
                "/v2/groups/joined_at_version",
            )?
            .send()
            .await?
            .service_error_for_status_with(refusals)
            .await?
            .protobuf()
            .await?;
        Ok(member.joined_at_version)
    }

    /// The avatar at `path`, which the group's state and its changes name.
    /// `None` for an empty one, or one that doesn't decrypt; one of more than
    /// 10 MiB, encrypted, is an error.
    #[tracing::instrument(skip(self, path, group_secret_params))]
    pub async fn retrieve_avatar(
        &self,
        path: &str,
        group_secret_params: GroupSecretParams,
    ) -> Result<Option<Vec<u8>>, ServiceError> {
        let mut push_service = self.push_service.clone();
        let download = push_service.get_from_cdn(0, path).await?;
        let mut encrypted = Vec::new();
        // The byte past the limit tells one that is too long from one at it.
        download
            .stream
            .take(MAX_ENCRYPTED_AVATAR_LEN + 1)
            .read_to_end(&mut encrypted)
            .await?;
        if encrypted.len() as u64 > MAX_ENCRYPTED_AVATAR_LEN {
            return Err(ServiceError::InvalidFrame {
                reason: "a group avatar of more than 10 MiB",
            });
        }
        Ok(
            GroupOperations::new(group_secret_params)
                .decrypt_avatar(&encrypted),
        )
    }

    /// The change a message brings with its group's context, which its sender
    /// may have made up: checked as
    /// [`GroupOperations::decrypt_group_change`] checks one. `None` for a
    /// context without a change, or without a master key.
    ///
    /// Go by the change's own [`version`](GroupChanges::version), which is
    /// signed, never by the context's `revision`, which isn't: an old change
    /// can come under a new one.
    pub fn decrypt_group_context(
        &self,
        group_context: &GroupContextV2,
    ) -> Result<Option<GroupChanges>, GroupDecodingError> {
        let (Some(master_key), Some(group_change)) =
            (&group_context.master_key, &group_context.group_change)
        else {
            return Ok(None);
        };
        let master_key = master_key
            .as_slice()
            .try_into()
            .map_err(|_| GroupDecodingError::WrongBlob)?;
        let params = GroupSecretParams::derive_from_master_key(
            GroupMasterKey::new(master_key),
        );
        GroupOperations::new(params)
            .decrypt_group_change(
                &proto::GroupChange::decode(group_change.as_slice())?,
                &self.server_public_params,
            )
            .map(Some)
    }
}

/// The groups server's refusals. What stands in front of the storage service
/// has answered 403 in its place, which must not read as a removal from the
/// group: only an answer with the `X-Signal-Timestamp` of Signal's servers is
/// the groups server's, as Signal-Android holds of every refusal, and
/// Signal-Desktop of a 403.
async fn refusals(
    response: HttpResponse,
) -> Result<HttpResponse, ServiceError> {
    #[derive(Deserialize)]
    struct Explained {
        message: Option<String>,
    }

    let status = response.status;
    // A 429 is HTTP's own rate limit (RFC 6585 §4), whoever gives it, and
    // keeps its `Retry-After`.
    if status.is_success() || status == StatusCode::TOO_MANY_REQUESTS {
        return Ok(response);
    }
    if response.header("x-signal-timestamp").is_none() {
        return Err(ServiceError::NotFromSignal { status });
    }
    Err(match status {
        StatusCode::BAD_REQUEST => GroupRefusal::Invalid {
            message: serde_json::from_str(&response.error_body().await)
                .ok()
                .and_then(|Explained { message }| message),
        },
        StatusCode::UNAUTHORIZED => GroupRefusal::Credential,
        StatusCode::FORBIDDEN => GroupRefusal::Forbidden,
        StatusCode::NOT_FOUND => GroupRefusal::NotFound,
        StatusCode::CONFLICT => GroupRefusal::Conflict,
        StatusCode::LOCKED => GroupRefusal::Terminated,
        // What it is on every endpoint.
        _ => return Ok(response),
    }
    .into())
}

/// Where the log goes on after a partial page from `from`: past the page's
/// last version, which its `Content-Range: versions <first>-<last>/<current>`
/// names.
fn next_page(
    response: &HttpResponse,
    from: u32,
) -> Result<NextGroupLogPage, ServiceError> {
    response
        .header(CONTENT_RANGE.as_str())
        .and_then(|range| {
            let (page, current) =
                range.strip_prefix("versions ")?.split_once('/')?;
            let (first, last) = page.split_once('-')?;
            let version = |digits: &str| digits.parse::<u32>().ok();
            Some((version(first)?, version(last)?, version(current)?))
        })
        // A page that starts past `from` leaves versions out, and one that
        // ends before it would be asked for again for ever.
        .filter(|(first, last, current)| {
            (*first..=*last).contains(&from) && last <= current
        })
        .and_then(|(_, last, current_version)| {
            Some(NextGroupLogPage {
                from: last.checked_add(1)?,
                current_version,
            })
        })
        .ok_or(ServiceError::InvalidFrame {
            reason: "a partial group log without a valid Content-Range",
        })
}

fn log_entry(
    operations: &GroupOperations,
    entry: proto::group_changes::GroupChangeState,
) -> Result<GroupLogEntry, ServiceError> {
    let state = entry
        .group_state
        .map(|state| operations.decrypt_group(state))
        .transpose()?;
    let changes = match entry
        .group_change
        .map(|change| operations.decrypt_trusted_group_change(&change))
    {
        // The state says where the change led. The server sends it with every
        // change of a newer epoch.
        Some(Err(error)) if state.is_some() => {
            tracing::warn!(%error, "taking a group's state for its change");
            None
        },
        changes => changes.transpose()?,
    };
    let version = match (&changes, &state) {
        (Some(changes), Some(state)) if changes.version != state.version => {
            return Err(ServiceError::InvalidFrame {
                reason: "a group log's change and state of two versions",
            })
        },
        (Some(changes), _) => changes.version,
        (None, Some(state)) => state.version,
        (None, None) => {
            return Err(ServiceError::InvalidFrame {
                reason: "a group log's entry without a change or a state",
            })
        },
    };
    Ok(GroupLogEntry {
        version,
        changes,
        state,
    })
}

/// The send endorsements of an answer that has any. Nothing but sends depends
/// on them, so ones that don't read cost only themselves.
fn endorsements(bytes: &[u8]) -> Option<GroupSendEndorsementsResponse> {
    if bytes.is_empty() {
        return None;
    }
    zkgroup::deserialize(bytes)
        .inspect_err(
            |error| tracing::warn!(%error, "ignoring group send endorsements"),
        )
        .ok()
}
