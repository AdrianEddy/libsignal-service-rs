//! Contact Discovery Service (CDSI) authentication
//!
//! Provides authentication credentials for CDSI contact lookup operations.
//!
use http::Method;
use libsignal_core::ServiceId;
use libsignal_net::auth::Auth;
use libsignal_net::cdsi::CdsiConnection;
use libsignal_net::connect_state::{
    ConnectState, ConnectionResources, WebSocketTransportConnectorFactory,
    SUGGESTED_CONNECT_CONFIG,
};
use libsignal_net_infra::dns::DnsResolver;
use libsignal_net_infra::utils::no_network_change_events;
use serde::Deserialize;

use crate::content::ServiceError;
use crate::push_service::response::SignalServiceResponse;
use crate::utils::TryIntoE164;
use crate::websocket::{Identified, SignalWebSocket};

pub use libsignal_net::cdsi::{LookupRequest, LookupResponseEntry};

/// CDSI authentication credentials
#[derive(Debug, Deserialize)]
struct CdsiAuth {
    pub username: String,
    pub password: String,
}

impl SignalWebSocket<Identified> {
    /// Get CDSI authentication credentials from the chat server.
    ///
    /// Returns username/password credentials for establishing an
    /// authenticated connection to the Contact Discovery Service.
    ///
    /// # Returns
    /// * `Ok(CdsiAuth)` - Authentication credentials
    /// * `Err(ServiceError)` - Network or protocol error
    async fn get_cdsi_auth(&mut self) -> Result<CdsiAuth, ServiceError> {
        let response = self
            .http_request(Method::GET, "/v2/directory/auth")?
            .send()
            .await?
            .service_error_for_status()
            .await?;

        response.json().await
    }

    /// Resolve phone numbers (with possible extra information) to accounts.
    ///
    /// Uses Contact Discovery Service (CDSI) via libsignal-net. The phone numbers
    /// are looked up inside an SGX enclave for privacy.
    ///
    /// The connection is the caller's: `transport` makes each route's TCP
    /// and TLS connection, and `dns_resolver` resolves the host names, so
    /// CDSI goes the way of the caller's other traffic. libsignal-net runs
    /// the WebSocket and the attested channel over them.
    ///
    /// # Arguments
    /// * `env` - The CDSI environment, such as `libsignal_net::env::PROD`
    /// * `lookup_request` - The CDSI lookup request containing phone numbers and other parameters
    /// * `transport` - Makes the TCP and TLS connections
    /// * `dns_resolver` - Resolves CDSI's host names
    ///
    /// # Returns
    /// * `Ok(Vec<LookupResponseEntry>)` - Each number's ACI and PNI, as far as CDSI gave them
    /// * `Err(ServiceError)` - Network or protocol error
    pub async fn discover_contacts(
        &mut self,
        env: &libsignal_net::env::Env<'_>,
        lookup_request: LookupRequest,
        transport: impl WebSocketTransportConnectorFactory,
        dns_resolver: &DnsResolver,
    ) -> Result<Vec<LookupResponseEntry>, ServiceError> {
        // 1. Get CDSI auth credentials from chat server
        let cdsi_auth_response = self.get_cdsi_auth().await?;

        let auth = Auth {
            username: cdsi_auth_response.username,
            password: cdsi_auth_response.password,
        };

        // 2. Set up connection infrastructure
        let connect_state = ConnectState::new_with_transport_connector(
            SUGGESTED_CONNECT_CONFIG,
            transport,
        );
        let network_change_event = no_network_change_events();

        let connection_resources = ConnectionResources {
            connect_state: &connect_state,
            dns_resolver,
            network_change_event: &network_change_event,
            confirmation_header_name: None,
        };

        // 3. Connect to CDSI using DirectOrProxyProvider::direct() wrapper
        let cdsi_endpoint = &env.cdsi;
        let cdsi_connection = CdsiConnection::connect_with(
            connection_resources,
            env.cdsi.domain_config.connect.service,
            libsignal_net_infra::route::DirectOrProxyProvider::direct(
                cdsi_endpoint.enclave_websocket_provider(
                    libsignal_net_infra::EnableDomainFronting::No,
                ),
            ),
            cdsi_endpoint.ws_config,
            &cdsi_endpoint.params,
            &auth,
        )
        .await?;

        let (_token, collector) =
            cdsi_connection.send_request(lookup_request).await?;
        let response = collector.collect().await?;

        Ok(response.records)
    }

    /// Resolve a single phone number (E.164 format, e.g., "+15551234567") to a ServiceId.
    ///
    /// Convenience wrapper that looks up a single phone number using CDSI.
    ///
    /// # Arguments
    /// * `env` - The CDSI environment, as for [`Self::discover_contacts`]
    /// * `phone_number` - Phone number in E.164 format (e.g., "+15551234567")
    /// * `transport`, `dns_resolver` - As for [`Self::discover_contacts`]
    ///
    /// # Returns
    /// * `Ok(Option<ServiceId>)` - The account's ACI, else its PNI (None if not found)
    /// * `Err(ServiceError)` - Network or protocol error
    pub async fn discover_contact_by_phone_number(
        &mut self,
        env: &libsignal_net::env::Env<'_>,
        phone_number: impl TryIntoE164,
        transport: impl WebSocketTransportConnectorFactory,
        dns_resolver: &DnsResolver,
    ) -> Result<Option<ServiceId>, ServiceError> {
        let lookup_request = LookupRequest {
            new_e164s: vec![phone_number
                .try_into_e164()
                .map_err(|_| ServiceError::InvalidPhoneNumber)?],
            ..Default::default()
        };

        let results = self
            .discover_contacts(env, lookup_request, transport, dns_resolver)
            .await?;
        Ok(results.into_iter().next().and_then(|entry| {
            entry
                .aci
                .map(ServiceId::from)
                .or(entry.pni.map(ServiceId::from))
        }))
    }
}
