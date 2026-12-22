//! A CDSI lookup over the caller's transport and DNS resolver.

#![cfg(feature = "cdsi")]

mod common;

use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    rc::Rc,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use async_trait::async_trait;
use futures::{channel::mpsc, future, StreamExt as _};
use libsignal_net::{cdsi::LookupError, env::PROD};
use libsignal_net_infra::{
    dns::{
        self,
        dns_lookup::{DnsLookup, DnsLookupRequest},
        lookup_result::LookupResult,
        DnsResolver,
    },
    errors::TransportConnectError,
    host::Host,
    route::{Connector, ConnectorFactory, DirectOrProxyRoute, TransportRoute},
    Connection, TransportInfo,
};
use libsignal_service::{
    push_service::ServiceError,
    websocket::{directory::LookupRequest, Identified},
};
use tokio::io::{
    AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream,
    ReadBuf,
};

use common::*;

/// Where the test's resolver says CDSI is: a documentation address, which no
/// connection ever reaches.
const CDSI_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);

/// The caller's DNS: every name resolves to [`CDSI_ADDRESS`], and the names
/// asked are kept.
#[derive(Debug)]
struct CallerDns(Arc<Mutex<Vec<String>>>);

#[async_trait]
impl DnsLookup for CallerDns {
    async fn dns_lookup(
        &self,
        request: DnsLookupRequest,
    ) -> dns::Result<LookupResult> {
        self.0.lock().unwrap().push(request.hostname.to_string());
        Ok(LookupResult::new(vec![CDSI_ADDRESS], vec![]))
    }
}

type Accepted = mpsc::UnboundedSender<(TransportRoute, DuplexStream)>;

/// The caller's transport: each connection is an in-memory stream, whose
/// other end goes to the test with the route it was made for.
struct CallerTransport(Accepted);

struct CallerConnector(Accepted);

impl ConnectorFactory<TransportRoute> for CallerTransport {
    type Connector = CallerConnector;
    type Connection = CallerStream;

    fn make(&self) -> CallerConnector {
        CallerConnector(self.0.clone())
    }
}

impl Connector<TransportRoute, ()> for CallerConnector {
    type Connection = CallerStream;
    type Error = TransportConnectError;

    fn connect_over(
        &self,
        (): (),
        route: TransportRoute,
        _log_tag: &str,
    ) -> impl Future<Output = Result<CallerStream, TransportConnectError>> + Send
    {
        let (ours, theirs) = tokio::io::duplex(4096);
        self.0
            .unbounded_send((route, theirs))
            .expect("the test takes the connection");
        future::ready(Ok(CallerStream(ours)))
    }
}

/// What the transport hands libsignal-net: a TLS stream, as far as it knows.
#[derive(Debug)]
struct CallerStream(DuplexStream);

impl Connection for CallerStream {
    fn transport_info(&self) -> TransportInfo {
        TransportInfo {
            local_addr: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 50_000),
            remote_addr: SocketAddr::new(CDSI_ADDRESS.into(), 443),
        }
    }
}

impl AsyncRead for CallerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for CallerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// An HTTP request's head, as `stream` carries it.
async fn read_head(stream: &mut DuplexStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.expect("the request's head"));
    }
    String::from_utf8(head).expect("an HTTP head")
}

/// The lookup asks the caller's resolver for CDSI's host name and the
/// caller's transport for a route to the address it gave, with that name as
/// the TLS server name, and writes its WebSocket upgrade, with the
/// credentials the chat server gave for CDSI, to the transport's stream.
/// This CDSI refuses the upgrade with a 429, so nothing goes past it.
#[tokio::test]
async fn caller_transport_and_resolver_used() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (service, transport) = push_service();
            let mut server = transport.accept_socket(&[]);
            let (mut ws, task) = service
                .ws::<Identified>(
                    "/v1/websocket/",
                    "/v1/keepalive",
                    &[],
                    Some(credentials()),
                    &mut rand::rng(),
                    Rc::new(ManualClock::default()),
                )
                .await
                .unwrap();
            tokio::task::spawn_local(task);

            let asked = Arc::new(Mutex::new(Vec::new()));
            let resolver = DnsResolver::new_custom(vec![(
                Box::new(CallerDns(Arc::clone(&asked))),
                Duration::from_secs(5),
            )]);
            let (accepted, mut connections) = mpsc::unbounded();
            let request = LookupRequest {
                new_e164s: vec!["+12015550100".parse().unwrap()],
                ..Default::default()
            };

            let cdsi = async {
                let auth = sent_request(server.next_sent().await);
                assert_eq!(
                    (auth.verb(), auth.path()),
                    ("GET", "/v2/directory/auth")
                );
                server.respond(
                    auth.id(),
                    200,
                    br#"{"username":"cdsi-user","password":"cdsi-pass"}"#,
                );
                let (route, mut stream) =
                    connections.next().await.expect("a connection");
                let head = read_head(&mut stream).await;
                stream
                    .write_all(
                        b"HTTP/1.1 429 Too Many Requests\r\n\
                          Retry-After: 9\r\n\
                          Content-Length: 0\r\n\r\n",
                    )
                    .await
                    .unwrap();
                (route, head, stream)
            };
            let (lookup, (route, head, _stream)) = future::join(
                ws.discover_contacts(
                    &PROD,
                    request,
                    CallerTransport(accepted),
                    &resolver,
                ),
                cdsi,
            )
            .await;

            assert!(
                matches!(
                    &lookup,
                    Err(ServiceError::CdsiLookupError(LookupError::RateLimited(retry)))
                        if retry.retry_after_seconds == 9
                ),
                "{lookup:?}"
            );
            assert_eq!(*asked.lock().unwrap(), ["cdsi.signal.org"]);
            assert_eq!(route.fragment.sni, Host::Domain("cdsi.signal.org".into()));
            let DirectOrProxyRoute::Direct(tcp) = &route.inner else {
                panic!("a direct route: {route:?}");
            };
            assert_eq!(
                (tcp.address, tcp.port.get()),
                (IpAddr::V4(CDSI_ADDRESS), 443)
            );

            let mut lines = head.lines();
            assert_eq!(
                lines.next(),
                Some(
                    format!(
                        "GET /v1/{}/discovery HTTP/1.1",
                        hex::encode(PROD.cdsi.params.mr_enclave.as_ref())
                    )
                    .as_str()
                )
            );
            let headers: Vec<(String, &str)> = lines
                .filter_map(|line| line.split_once(':'))
                .map(|(name, value)| (name.to_ascii_lowercase(), value.trim()))
                .collect();
            let header = |name: &str| {
                headers
                    .iter()
                    .find(|(n, _)| n == name)
                    .map(|&(_, value)| value)
            };
            assert_eq!(header("host"), Some("cdsi.signal.org"));
            assert_eq!(
                header("authorization"),
                Some(basic("cdsi-user:cdsi-pass").as_str())
            );
        })
        .await;
}
