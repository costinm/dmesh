//! Local tagged-CBOR method registry, stream adapter, and compact wire structs
//! shared by `lmesh-wifi` and `lmesh`.

use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use fval::wire::{Decoder, Encoder, SliceSink, op};
use frpc::envelope::{
    PrefixDecode, Record, decode, decode_envelope_prefix, decode_prefix,
    encode_error_header, encode_numeric_error, encode_numeric_response,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const RADIO_TELEMETRY_COMPONENT: u64 = 7;
pub const NAN_STATUS_METHOD: u64 = 1;
pub const NOW_METRICS_METHOD: u64 = 2;
pub const NAN_METRICS_METHOD: u64 = 3;
pub const UDP6_METRICS_METHOD: u64 = 4;
pub const WIFI_LINK_METRICS_METHOD: u64 = 5;

pub const TELEMETRY_COMPONENT: u64 = mesh::generated_api_ids::COMPONENT_TELEMETRY as u64;
pub const DEVICE_METHOD: u64 = mesh::generated_api_ids::METHOD_TELEMETRY_DEVICE as u64;
pub const MEMORY_METHOD: u64 = mesh::generated_api_ids::METHOD_TELEMETRY_MEMORY as u64;
pub const BATTERY_METHOD: u64 = mesh::generated_api_ids::METHOD_TELEMETRY_BATTERY as u64;
pub const POWER_METHOD: u64 = mesh::generated_api_ids::METHOD_TELEMETRY_POWER as u64;
pub const QUIC_METRICS_METHOD: u64 = mesh::generated_api_ids::METHOD_TELEMETRY_QUIC as u64;
pub const QUIC_ASSOCIATIONS_METHOD: u64 =
    mesh::generated_api_ids::METHOD_TELEMETRY_QUIC_ASSOCIATIONS as u64;
pub const BEARERS_METHOD: u64 = mesh::generated_api_ids::METHOD_TELEMETRY_BEARERS as u64;

pub const NET_COMPONENT: u64 = 225;
pub const NET_STATUS_METHOD: u64 = 1;
pub const NET_BSSID_CHECK_METHOD: u64 = 2;
pub const NET_BSSID_SWITCH_METHOD: u64 = 3;
pub const NET_RECONCILE_METHOD: u64 = 4;
pub const NET_POWER_SAVE_METHOD: u64 = 5;
pub const NET_CONFIGURE_IP_METHOD: u64 = 6;
pub const NET_WIFI_SCAN_METHOD: u64 = 7;

/// Fixed capacity of registrable methods per registry instance.
pub const REGISTRY_CAPACITY: usize = 128;

/// How a request reached the handler.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Delivery {
    #[default]
    Stream,
    Message,
    Datagram,
}

/// Provenance and timeout metadata supplied by the ingress that owns the stream.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CallContext {
    pub delivery: Delivery,
    pub local: bool,
    pub timeout_ms: Option<u64>,
    pub peer: Option<mesh::auth::PeerIdentity>,
}

impl CallContext {
    pub fn local() -> Self {
        Self {
            delivery: Delivery::Stream,
            local: true,
            timeout_ms: None,
            peer: None,
        }
    }

    pub fn local_peer(peer: mesh::auth::PeerIdentity) -> Self {
        Self {
            delivery: Delivery::Stream,
            local: true,
            timeout_ms: None,
            peer: Some(peer),
        }
    }

    pub fn remote_peer(peer: mesh::auth::PeerIdentity) -> Self {
        Self {
            delivery: Delivery::Stream,
            local: false,
            timeout_ms: None,
            peer: Some(peer),
        }
    }

    pub fn anon() -> Self {
        Self::remote_peer(mesh::auth::PeerIdentity::anon())
    }

    pub fn is_authenticated(&self) -> bool {
        self.peer.as_ref().is_some_and(|p| !p.is_anonymous())
    }
}

/// Identity of one registered method.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Method {
    pub component: u64,
    pub component_name: &'static str,
    pub method: u64,
    pub method_name: &'static str,
}

impl Method {
    pub const fn new(
        component: u64,
        component_name: &'static str,
        method: u64,
        method_name: &'static str,
    ) -> Self {
        Self {
            component,
            component_name,
            method,
            method_name,
        }
    }

    pub fn wire_name(&self) -> String {
        if self.component_name.is_empty() {
            String::from(self.method_name)
        } else {
            format!("{}.{}", self.component_name, self.method_name)
        }
    }
}

pub mod methods {
    use super::{
        BEARERS_METHOD, DEVICE_METHOD, MEMORY_METHOD, Method, NAN_METRICS_METHOD,
        NAN_STATUS_METHOD, NET_COMPONENT, NET_WIFI_SCAN_METHOD, NOW_METRICS_METHOD,
        QUIC_ASSOCIATIONS_METHOD, QUIC_METRICS_METHOD, RADIO_TELEMETRY_COMPONENT,
        TELEMETRY_COMPONENT, UDP6_METRICS_METHOD, WIFI_LINK_METRICS_METHOD,
    };
    use dmesh_discovery::{announce, control};

    pub const SETTINGS_GET: Method = Method::new(
        control::CONTROL_COMPONENT,
        "settings",
        control::SETTINGS_GET,
        "get",
    );
    pub const SETTINGS_SET: Method = Method::new(
        control::CONTROL_COMPONENT,
        "settings",
        control::SETTINGS_SET,
        "set",
    );
    pub const SETTINGS_LIST: Method = Method::new(
        control::CONTROL_COMPONENT,
        "settings",
        control::SETTINGS_LIST,
        "list",
    );
    pub const TRANSPORT_SET: Method = Method::new(
        control::CONTROL_COMPONENT,
        "transport",
        control::TRANSPORT_SET,
        "set",
    );

    pub const COMPANION_PAIR: Method = Method::new(209, "companion", 1, "pair");
    pub const COMPANION_UNPAIR: Method = Method::new(209, "companion", 2, "unpair");

    pub const WIFI_SCAN: Method = Method::new(
        NET_COMPONENT,
        "net",
        NET_WIFI_SCAN_METHOD,
        "wifi_scan",
    );

    pub const DISCOVERY_NODES: Method = Method::new(
        announce::ANNOUNCE_COMPONENT,
        "discovery",
        announce::ANNOUNCE_DEVICES_OBSERVED,
        "nodes",
    );
    pub const DISCOVERY_ACTIVE: Method = Method::new(
        announce::ANNOUNCE_COMPONENT,
        "discovery",
        announce::ANNOUNCE_DISCOVERY_ACTIVE,
        "active",
    );
    pub const NAN_WAKEUP: Method = Method::new(
        announce::ANNOUNCE_COMPONENT,
        "nan",
        announce::ANNOUNCE_NAN_WAKEUP,
        "wakeup",
    );
    pub const NAN_PAIR_WAKEUP: Method = Method::new(
        announce::ANNOUNCE_COMPONENT,
        "nan",
        announce::ANNOUNCE_NAN_PAIR_WAKEUP,
        "pair_wakeup",
    );

    const fn radio_telemetry(method: u64, name: &'static str) -> Method {
        Method::new(RADIO_TELEMETRY_COMPONENT, "radio_telemetry", method, name)
    }
    pub const TELEMETRY_NAN_STATUS: Method = radio_telemetry(NAN_STATUS_METHOD, "nan_status");
    pub const TELEMETRY_NOW_METRICS: Method = radio_telemetry(NOW_METRICS_METHOD, "now");
    pub const TELEMETRY_NAN_METRICS: Method = radio_telemetry(NAN_METRICS_METHOD, "nan");
    pub const TELEMETRY_UDP6_METRICS: Method = radio_telemetry(UDP6_METRICS_METHOD, "udp6");
    pub const TELEMETRY_WIFI_LINK_METRICS: Method =
        radio_telemetry(WIFI_LINK_METRICS_METHOD, "wifi_link");

    const fn telemetry(method: u64, name: &'static str) -> Method {
        Method::new(TELEMETRY_COMPONENT, "telemetry", method, name)
    }
    pub const TELEMETRY_QUIC_METRICS: Method = telemetry(QUIC_METRICS_METHOD, "quic");
    pub const TELEMETRY_QUIC_ASSOCIATIONS: Method =
        telemetry(QUIC_ASSOCIATIONS_METHOD, "quic_associations");
    pub const TELEMETRY_BEARERS: Method = telemetry(BEARERS_METHOD, "bearers");
    pub const TELEMETRY_MEMORY: Method = telemetry(MEMORY_METHOD, "memory");
    pub const TELEMETRY_DEVICE: Method = telemetry(DEVICE_METHOD, "device");

    pub const PROBE_START: Method = Method::new(
        quic_tools::PROBE_COMPONENT,
        "probe",
        quic_tools::PROBE_START,
        "start",
    );
    pub const PROBE_HANDLER: Method = Method::new(
        quic_tools::PROBE_COMPONENT,
        "probe",
        quic_tools::PROBE_HANDLER,
        "handler",
    );

    const fn net(method: u64, name: &'static str) -> Method {
        Method::new(super::NET_COMPONENT, "net", method, name)
    }
    pub const NET_STATUS: Method = net(super::NET_STATUS_METHOD, "status");
    pub const NET_BSSID_CHECK: Method = net(super::NET_BSSID_CHECK_METHOD, "bssid_check");
    pub const NET_BSSID_SWITCH: Method = net(super::NET_BSSID_SWITCH_METHOD, "bssid_switch");
    pub const NET_RECONCILE: Method = net(super::NET_RECONCILE_METHOD, "reconcile");
    pub const NET_POWER_SAVE: Method = net(super::NET_POWER_SAVE_METHOD, "power_save");
    pub const NET_CONFIGURE_IP: Method = net(super::NET_CONFIGURE_IP_METHOD, "configure_ip");
}

/// One inbound request header seen by a unary handler.
#[derive(Clone, Debug)]
pub struct Call<'a> {
    pub record: Record<'a>,
    pub data: &'a [u8],
    pub fin: bool,
    pub context: CallContext,
}

pub type Reply<'a> = Pin<Box<dyn Future<Output = Option<Vec<u8>>> + Send + 'a>>;

pub trait Handler: Send + Sync + 'static {
    fn call<'a>(&'a self, call: Call<'a>) -> Reply<'a>;
}

/// Policy wrapper serving a method only to local ingress.
#[derive(Clone)]
pub struct LocalOnly<H>(pub H);

impl<H: Handler> Handler for LocalOnly<H> {
    fn call<'a>(&'a self, call: Call<'a>) -> Reply<'a> {
        if call.context.local {
            self.0.call(call)
        } else {
            Box::pin(core::future::ready(None))
        }
    }
}

/// Policy wrapper requiring an authenticated (non-anonymous) caller identity.
#[derive(Clone)]
pub struct Authorized<H>(pub H);

impl<H: Handler> Handler for Authorized<H> {
    fn call<'a>(&'a self, call: Call<'a>) -> Reply<'a> {
        if call.context.is_authenticated() {
            return self.0.call(call);
        }
        let reply = (|| {
            let (_component, _method) = numeric_names(&call.record)?;
            let outcome = error_outcome(
                &call.record,
                call.context.delivery,
                b"unauthorized: authentication required",
            )?;
            match outcome {
                StreamOutcome::Header(bytes) => Some(bytes),
                StreamOutcome::Nodes { .. } | StreamOutcome::Probe { .. } => None,
            }
        })();
        Box::pin(core::future::ready(reply))
    }
}

/// Outcome of opening a registered method on a stream.
pub enum StreamOutcome {
    /// Complete response header with no trailing stream body.
    Header(Vec<u8>),
    /// `discovery.nodes` response header followed by `NodesSource` chunks and `END`.
    Nodes {
        header: Vec<u8>,
        source: dmesh_discovery::nodes::NodesSource,
    },
    /// `probe.handler` upload/download stream exchange.
    Probe {
        id: u64,
        request: quic_tools::ProbeServiceRequest,
    },
}

pub type OpenStreamFuture<'a> = Pin<Box<dyn Future<Output = Option<StreamOutcome>> + Send + 'a>>;

/// Stream-capable method handler registered in [`Registry::register_stream`].
pub trait MethodStreamHandler: Send + Sync + 'static {
    fn open<'a>(&'a self, call: Call<'a>) -> OpenStreamFuture<'a>;
}

struct UnaryStream<H>(H);

impl<H: Handler> MethodStreamHandler for UnaryStream<H> {
    fn open<'a>(&'a self, call: Call<'a>) -> OpenStreamFuture<'a> {
        let reply = self.0.call(call);
        Box::pin(async move { reply.await.map(StreamOutcome::Header) })
    }
}

/// Stream handler for `probe.handler` (`8, 2`) when registered directly on [`Registry`].
#[derive(Clone, Copy, Default)]
pub struct ProbeStreamHandler;

impl MethodStreamHandler for ProbeStreamHandler {
    fn open<'a>(&'a self, call: Call<'a>) -> OpenStreamFuture<'a> {
        let outcome = quic_tools::decode_probe_handler_record(call.record).and_then(|(id, req)| {
            req.is_accepted_by_handler()
                .then_some(StreamOutcome::Probe { id, request: req })
        });
        Box::pin(core::future::ready(outcome))
    }
}

struct Entry {
    method: Method,
    handler: Arc<dyn MethodStreamHandler>,
}

/// Fixed-capacity method table (`REGISTRY_CAPACITY` entries).
#[derive(Default)]
pub struct Registry {
    entries: RwLock<Vec<Entry>>,
}

impl Registry {
    pub fn new() -> Self {
        Self {
            entries: RwLock::new(Vec::new()),
        }
    }

    pub fn register(&self, method: Method, handler: impl Handler) -> bool {
        self.publish(method, Arc::new(UnaryStream(handler)))
    }

    pub fn register_stream(&self, method: Method, handler: impl MethodStreamHandler) -> bool {
        self.publish(method, Arc::new(handler))
    }

    pub fn register_all<H: Handler + Clone>(&self, methods: &[Method], handler: H) -> bool {
        methods
            .iter()
            .all(|method| self.register(*method, handler.clone()))
    }

    fn publish(&self, method: Method, handler: Arc<dyn MethodStreamHandler>) -> bool {
        if method.component == 0 {
            return false;
        }
        let mut guard = self
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= REGISTRY_CAPACITY
            || guard
                .iter()
                .any(|e| e.method.component == method.component && e.method.method == method.method)
        {
            return false;
        }
        guard.push(Entry { method, handler });
        true
    }

    fn lookup(&self, component: u64, method: u64) -> Option<Arc<dyn MethodStreamHandler>> {
        let guard = self
            .entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .iter()
            .find(|e| e.method.component == component && e.method.method == method)
            .map(|e| e.handler.clone())
    }

    pub fn methods(&self) -> Vec<Method> {
        let guard = self
            .entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut methods: Vec<Method> = guard.iter().map(|e| e.method).collect();
        methods.sort_by_key(|m| (m.component, m.method));
        methods.dedup_by_key(|m| (m.component, m.method));
        methods
    }

    pub async fn open<'a>(
        &self,
        record: Record<'a>,
        header: &'a [u8],
        mut context: CallContext,
    ) -> Option<StreamOutcome> {
        context.timeout_ms = record.timeout.or(context.timeout_ms);
        let delivery = context.delivery;
        let (component, method) = numeric_names(&record)?;
        if let Some(handler) = self.lookup(component, method) {
            let call = Call {
                record,
                data: header,
                fin: true,
                context,
            };
            if let Some(outcome) = handler.open(call).await {
                return Some(outcome);
            }
        }
        error_outcome(&record, delivery, b"unsupported or invalid stream request")
    }

    pub async fn dispatch(&self, data: &[u8], _fin: bool, context: CallContext) -> Option<Vec<u8>> {
        let record = decode(data)?;
        let delivery = context.delivery;
        let outcome = self.open(record, data, context).await?;
        match outcome {
            StreamOutcome::Header(header) => Some(header),
            StreamOutcome::Nodes { .. } | StreamOutcome::Probe { .. } => {
                match error_outcome(
                    &record,
                    delivery,
                    b"method requires a stream body",
                )? {
                    StreamOutcome::Header(header) => Some(header),
                    StreamOutcome::Nodes { .. } | StreamOutcome::Probe { .. } => None,
                }
            }
        }
    }
}

fn error_outcome(
    record: &Record<'_>,
    delivery: Delivery,
    message: &[u8],
) -> Option<StreamOutcome> {
    if record.to.is_some() || delivery != Delivery::Stream {
        return None;
    }
    let mut response = [0u8; 96];
    let used = encode_numeric_error(record.id?, message, &mut response)?;
    Some(StreamOutcome::Header(response[..used].to_vec()))
}

/// Object-safe asynchronous byte stream accepted by an application handler.
pub trait AcceptedStream: AsyncRead + AsyncWrite + Unpin {}

impl<T> AcceptedStream for T where T: AsyncRead + AsyncWrite + Unpin {}

pub trait StreamHandler: Send + Sync {
    fn accept<'a>(
        &'a self,
        stream: &'a mut dyn AcceptedStream,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + 'a>>;
}

/// How [`RegistryStreamHandler`] resolves caller identity for incoming streams.
#[derive(Clone)]
pub enum StreamPeerMode {
    Anon,
    Fixed(CallContext),
    Uds {
        peer_uid: u32,
        current_uid: u32,
        auth: Arc<mesh::auth::AuthConfig>,
    },
}

/// Serves handler streams (header + optional body + FIN) from a [`Registry`].
#[derive(Clone)]
pub struct RegistryStreamHandler {
    registry: Arc<Registry>,
    peer: StreamPeerMode,
    rewrite: Option<fn(&[u8]) -> Option<Vec<u8>>>,
}

impl RegistryStreamHandler {
    pub fn new(registry: Arc<Registry>) -> Self {
        Self {
            registry,
            peer: StreamPeerMode::Anon,
            rewrite: None,
        }
    }

    pub fn local(mut self) -> Self {
        self.peer = StreamPeerMode::Fixed(CallContext::local());
        self
    }

    pub fn with_peer_mode(mut self, peer: StreamPeerMode) -> Self {
        self.peer = peer;
        self
    }

    pub fn with_header_rewrite(mut self, rewrite: fn(&[u8]) -> Option<Vec<u8>>) -> Self {
        self.rewrite = Some(rewrite);
        self
    }

    pub async fn serve<S>(&self, stream: &mut S) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + ?Sized,
    {
        let mut buffer = Vec::with_capacity(512);
        let mut chunk = [0u8; 2048];
        let header_len = loop {
            match decode_envelope_prefix(&buffer) {
                PrefixDecode::Complete { body_offset, .. } => break body_offset,
                PrefixDecode::Invalid => {
                    // Text-named envelopes (e.g. `mesh.initialize`) can be rewritten to
                    // numeric IDs below once one complete Part 1 container has been read.
                    let is_container = matches!(
                        buffer.first().copied(),
                        Some(op::TAGGED | op::MAP)
                    );
                    if is_container {
                        let mut dec = Decoder::new(&buffer);
                        match dec.skip() {
                            Ok(()) if dec.position() <= frpc::envelope::MAX_ENVELOPE_BYTES => {
                                break dec.position();
                            }
                            Err(fval::Error::NeedMore)
                                if buffer.len() < frpc::envelope::MAX_ENVELOPE_BYTES =>
                            {
                                let count = stream.read(&mut chunk).await?;
                                if count == 0 {
                                    return write_error_and_shutdown(
                                        stream,
                                        None,
                                        b"request ended inside its header",
                                    )
                                    .await;
                                }
                                buffer.extend_from_slice(&chunk[..count]);
                                continue;
                            }
                            _ => {}
                        }
                    }
                    return write_error_and_shutdown(stream, None, b"invalid request header").await;
                }
                PrefixDecode::Incomplete => {
                    let count = stream.read(&mut chunk).await?;
                    if count == 0 {
                        return write_error_and_shutdown(
                            stream,
                            None,
                            b"request ended inside its header",
                        )
                        .await;
                    }
                    buffer.extend_from_slice(&chunk[..count]);
                }
            }
        };
        let pending = buffer.split_off(header_len);
        let mut header = buffer;
        let delegated = match &self.peer {
            StreamPeerMode::Uds { .. } => {
                mesh::cbor::decode_record(&header).ok().and_then(|r| r.from)
            }
            StreamPeerMode::Anon | StreamPeerMode::Fixed(_) => None,
        };
        if let Some(rewritten) = self.rewrite.and_then(|rewrite| rewrite(&header)) {
            header = rewritten;
        }
        let record = if decode_prefix(&header).is_some() {
            decode_prefix(&header).expect("checked above").0
        } else if delegated.is_some() {
            // If frpc::envelope rejects unknown root key 12 (`from`), strip it
            // after extracting `delegated` above.
            if let Ok(mut parsed) = mesh::cbor::decode_record(&header) {
                parsed.from = None;
                if let Ok(stripped) = mesh::cbor::encode_record(&parsed) {
                    header = stripped;
                }
            }
            let Some((record, _)) = decode_prefix(&header) else {
                return write_error_and_shutdown(stream, None, b"invalid request header").await;
            };
            record
        } else {
            return write_error_and_shutdown(stream, None, b"invalid request header").await;
        };
        let context = match &self.peer {
            StreamPeerMode::Anon => CallContext::anon(),
            StreamPeerMode::Fixed(ctx) => ctx.clone(),
            StreamPeerMode::Uds {
                peer_uid,
                current_uid,
                auth,
            } => match auth.resolve_uds_peer(*peer_uid, *current_uid, delegated.as_ref()) {
                Ok(peer) => CallContext::local_peer(peer),
                Err(reason) => {
                    return write_error_and_shutdown(stream, record.id, reason.as_bytes()).await;
                }
            },
        };
        let timeout = record.timeout.map(Duration::from_millis);
        let id = record.id;
        let exchange = async {
            match self.registry.open(record, &header, context).await {
                None => stream.shutdown().await,
                Some(StreamOutcome::Header(resp)) => {
                    stream.write_all(&resp).await?;
                    stream.shutdown().await
                }
                Some(StreamOutcome::Nodes { header, mut source }) => {
                    stream.write_all(&header).await?;
                    while !source.is_done() {
                        if let Some(bytes) = source.peek_chunk() {
                            let n = bytes.len();
                            stream.write_all(bytes).await?;
                            source.consume(n);
                        } else {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    }
                    stream.shutdown().await
                }
                Some(StreamOutcome::Probe { id, request }) => {
                    serve_probe_outcome(id, request, &pending, stream).await
                }
            }
        };
        match timeout {
            None => exchange.await,
            Some(limit) => match tokio::time::timeout(limit, exchange).await {
                Ok(result) => result,
                Err(_) => write_error_and_shutdown(stream, id, b"timeout").await,
            },
        }
    }
}

impl StreamHandler for RegistryStreamHandler {
    fn accept<'a>(
        &'a self,
        stream: &'a mut dyn AcceptedStream,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + 'a>> {
        Box::pin(self.serve(stream))
    }
}

async fn write_error_and_shutdown<S>(
    stream: &mut S,
    id: Option<u64>,
    message: &[u8],
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    stream.write_all(&encode_error_header(id, message)).await?;
    stream.shutdown().await
}

async fn serve_probe_outcome<S>(
    id: u64,
    request: quic_tools::ProbeServiceRequest,
    prefetched_body: &[u8],
    stream: &mut S,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut chunk = [0u8; 2048];
    let plan = quic_tools::ProbePlan::from_request(
        request.workload(),
        quic_tools::DEFAULT_PROBE_MAX_STREAM_PAYLOAD,
    );

    if request.upload_bytes() != 0 {
        let mut upload_payload =
            quic_tools::ProbePayload::new(request.upload_bytes(), plan.packet_size).ok_or_else(
                || io::Error::new(io::ErrorKind::InvalidInput, "invalid probe upload"),
            )?;
        let mut rejected = false;
        if !prefetched_body.is_empty()
            && upload_payload
                .consume(prefetched_body, request.verify)
                .is_err()
        {
            rejected = true;
        }
        while !rejected {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                if !upload_payload.is_complete() {
                    rejected = true;
                }
                break;
            }
            if upload_payload.consume(&chunk[..n], request.verify).is_err() {
                rejected = true;
                break;
            }
        }
        if rejected {
            let mut err = [0u8; 96];
            if let Some(len) = encode_numeric_error(
                id,
                b"invalid probe upload",
                &mut err,
            ) {
                stream.write_all(&err[..len]).await?;
            }
            return stream.shutdown().await;
        }
    }

    let mut resp_header = [0u8; 96];
    let header_len = quic_tools::encode_probe_handler_upload_response(
        id,
        request.download_bytes(),
        plan.packet_size,
        request.upload_bytes(),
        &mut resp_header,
    )
    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "encode response"))?;
    stream.write_all(&resp_header[..header_len]).await?;

    if request.download_bytes() != 0 {
        let mut down_payload =
            quic_tools::ProbePayload::new(request.download_bytes(), plan.packet_size).ok_or_else(
                || io::Error::new(io::ErrorKind::InvalidInput, "invalid probe download"),
            )?;
        let mut out_chunk = vec![0u8; plan.packet_size.max(8)];
        while !down_payload.is_complete() {
            let count = down_payload.fill(&mut out_chunk);
            stream.write_all(&out_chunk[..count]).await?;
        }
    }
    stream.shutdown().await
}

/// Tag-keyed CBOR map marshalling matching `API.md` field tags.
pub trait TaggedCbor: Sized {
    fn encode_cbor(&self) -> Vec<u8>;
    fn decode_cbor(input: &[u8]) -> Result<Self, String>;
}

pub fn response_with_result(
    _component: u64,
    _method: u64,
    id: u64,
    result: &[u8],
) -> Option<Vec<u8>> {
    let mut out = vec![0u8; result.len() + 48];
    let used = encode_numeric_response(id, result, &mut out)?;
    out.truncate(used);
    Some(out)
}

fn numeric_names(record: &Record<'_>) -> Option<(u64, u64)> {
    if record.component.is_some() || record.event.is_some() {
        return None;
    }
    Some((u64::from(record.cid?), u64::from(record.method?)))
}

/// Typed registry handler decoding request tags and encoding correlated response tags.
pub struct TypedHandler<Req, Resp, F> {
    handler: F,
    _types: PhantomData<fn(Req) -> Resp>,
}

impl<Req, Resp, F> TypedHandler<Req, Resp, F> {
    pub fn new(handler: F) -> Self {
        Self {
            handler,
            _types: PhantomData,
        }
    }
}

impl<Req, Resp, F: Clone> Clone for TypedHandler<Req, Resp, F> {
    fn clone(&self) -> Self {
        Self::new(self.handler.clone())
    }
}

impl<Req, Resp, F, Fut> Handler for TypedHandler<Req, Resp, F>
where
    Req: TaggedCbor + Send + 'static,
    Resp: TaggedCbor + Send + 'static,
    F: Fn(Req, CallContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Resp, String>> + Send + 'static,
{
    fn call<'a>(&'a self, call: Call<'a>) -> Reply<'a> {
        Box::pin(async move {
            let id = call.record.id?;
            let (component, method) = numeric_names(&call.record)?;
            let outcome = match Req::decode_cbor(call.record.fields.unwrap_or(&[op::TAGGED, op::BREAK])) {
                Ok(request) => (self.handler)(request, call.context).await,
                Err(error) => Err(format!("invalid request: {error}")),
            };
            match outcome {
                Ok(value) => response_with_result(component, method, id, &value.encode_cbor()),
                Err(message) => {
                    let mut out = vec![0u8; message.len() + 48];
                    encode_numeric_error(id, message.as_bytes(), &mut out).map(
                        |used| {
                            out.truncate(used);
                            out
                        },
                    )
                }
            }
        })
    }
}

// --- Compact tag-keyed CBOR API structs (`API.md`) ---

fn encode_with_growth(mut write_fn: impl FnMut(&mut [u8]) -> Option<usize>) -> Vec<u8> {
    let mut size = 256;
    loop {
        let mut out = vec![0u8; size];
        if let Some(used) = write_fn(&mut out) {
            out.truncate(used);
            return out;
        }
        size *= 2;
    }
}

fn decode_empty_map<T: Default>(input: &[u8]) -> Result<T, String> {
    let mut d = Decoder::new(input);
    d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
    while !d.at_container_end() {
        let _ = d.uint().map_err(|_| "invalid field tag")?;
        d.skip().map_err(|_| "invalid value")?;
    }
    Ok(T::default())
}

fn read_text(d: &mut Decoder<'_>) -> Result<String, String> {
    String::from_utf8(d.bytes().map_err(|_| "invalid text")?.to_vec())
        .map_err(|_| "invalid UTF-8".to_owned())
}

fn read_u8(d: &mut Decoder<'_>) -> Result<u8, String> {
    u8::try_from(d.uint().map_err(|_| "invalid unsigned integer")?)
        .map_err(|_| "integer out of range".to_owned())
}

fn read_u16(d: &mut Decoder<'_>) -> Result<u16, String> {
    u16::try_from(d.uint().map_err(|_| "invalid unsigned integer")?)
        .map_err(|_| "integer out of range".to_owned())
}

fn read_u32(d: &mut Decoder<'_>) -> Result<u32, String> {
    u32::try_from(d.uint().map_err(|_| "invalid unsigned integer")?)
        .map_err(|_| "integer out of range".to_owned())
}

fn read_u64(d: &mut Decoder<'_>) -> Result<u64, String> {
    Ok(d.uint().map_err(|_| "invalid unsigned integer")?)
}

fn read_i8(d: &mut Decoder<'_>) -> Result<i8, String> {
    i8::try_from(d.int().map_err(|_| "invalid integer")?)
        .map_err(|_| "integer out of range".to_owned())
}

fn read_i32(d: &mut Decoder<'_>) -> Result<i32, String> {
    i32::try_from(d.int().map_err(|_| "invalid integer")?)
        .map_err(|_| "integer out of range".to_owned())
}

fn read_bool(d: &mut Decoder<'_>) -> Result<bool, String> {
    d.bool().map_err(|_| "invalid bool".to_owned())
}

macro_rules! empty_cbor_struct {
    ($name:ident) => {
        #[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
        pub struct $name;

        impl TaggedCbor for $name {
            fn encode_cbor(&self) -> Vec<u8> {
                vec![op::TAGGED, op::BREAK]
            }

            fn decode_cbor(input: &[u8]) -> Result<Self, String> {
                decode_empty_map(input)
            }
        }
    };
}

empty_cbor_struct!(DiscoveryActiveResponse);
empty_cbor_struct!(TransportSetResponse);
empty_cbor_struct!(CompanionPairResponse);
empty_cbor_struct!(CompanionUnpairResponse);
empty_cbor_struct!(TelemetryNanStatusRequest);
empty_cbor_struct!(TelemetryNowRequest);
empty_cbor_struct!(TelemetryNanRequest);
empty_cbor_struct!(TelemetryUdp6Request);
empty_cbor_struct!(TelemetryWifiLinkRequest);
empty_cbor_struct!(TelemetryQuicRequest);
empty_cbor_struct!(TelemetryQuicAssociationsRequest);
empty_cbor_struct!(TelemetryBearersRequest);
empty_cbor_struct!(TelemetryMemoryRequest);

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct DiscoveryActiveRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub medium: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
}

impl TaggedCbor for DiscoveryActiveRequest {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            if let Some(v) = &self.medium {
                e.uint(40).ok()?;
                e.bytes(v.as_bytes()).ok()?;
            }
            if let Some(v) = &self.to {
                e.uint(41).ok()?;
                e.bytes(v.as_bytes()).ok()?;
            }
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                40 => out.medium = Some(read_text(&mut d)?),
                41 => out.to = Some(read_text(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct CompanionPairRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vip6: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baud: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psm: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_public_key_b64: Option<String>,
}

impl TaggedCbor for CompanionPairRequest {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            if let Some(v) = &self.kind {
                e.uint(1).ok()?;
                e.bytes(v.as_bytes()).ok()?;
            }
            if let Some(v) = &self.id {
                e.uint(2).ok()?;
                e.bytes(v.as_bytes()).ok()?;
            }
            if let Some(v) = &self.vip6 {
                e.uint(3).ok()?;
                e.bytes(v.as_bytes()).ok()?;
            }
            if let Some(v) = &self.baud {
                e.uint(4).ok()?;
                e.uint(u64::from(*v)).ok()?;
            }
            if let Some(v) = &self.psm {
                e.uint(5).ok()?;
                e.uint(u64::from(*v)).ok()?;
            }
            if let Some(v) = &self.name {
                e.uint(6).ok()?;
                e.bytes(v.as_bytes()).ok()?;
            }
            if let Some(v) = &self.root_public_key_b64 {
                e.uint(7).ok()?;
                e.bytes(v.as_bytes()).ok()?;
            }
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.kind = Some(read_text(&mut d)?),
                2 => out.id = Some(read_text(&mut d)?),
                3 => out.vip6 = Some(read_text(&mut d)?),
                4 => out.baud = Some(read_u32(&mut d)?),
                5 => out.psm = Some(read_u16(&mut d)?),
                6 => out.name = Some(read_text(&mut d)?),
                7 => out.root_public_key_b64 = Some(read_text(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct CompanionUnpairRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

impl TaggedCbor for CompanionUnpairRequest {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            if let Some(v) = &self.kind {
                e.uint(1).ok()?;
                e.bytes(v.as_bytes()).ok()?;
            }
            if let Some(v) = &self.id {
                e.uint(2).ok()?;
                e.bytes(v.as_bytes()).ok()?;
            }
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.kind = Some(read_text(&mut d)?),
                2 => out.id = Some(read_text(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TransportSetRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_tx_rate: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sta_driver_tx: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sta_bssid_check_disabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sta_ampdu_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sta_11b_rates_disabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sta_raw_rx_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub espnow_capture: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nan_dw_interval: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ap: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uart: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ndp: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ble: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uart_mode: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uart_baud: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uart_port: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radio_mode: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radio_frequency: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radio_bandwidth: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radio_bitrate: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radio_tx_power: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radio_spreading_factor: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radio_coding_rate: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ap_ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ap_passphrase: Option<String>,
}

impl TaggedCbor for TransportSetRequest {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            if let Some(v) = &self.mode { e.uint(1).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.ssid { e.uint(2).ok()?; e.bytes(v.as_bytes()).ok()?; }
            if let Some(v) = &self.bssid { e.uint(3).ok()?; e.bytes(v.as_bytes()).ok()?; }
            if let Some(v) = &self.channel { e.uint(4).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.raw_tx_rate { e.uint(5).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.sta_driver_tx { e.uint(6).ok()?; e.bool(*v).ok()?; }
            if let Some(v) = &self.sta_bssid_check_disabled { e.uint(7).ok()?; e.bool(*v).ok()?; }
            if let Some(v) = &self.sta_ampdu_enabled { e.uint(8).ok()?; e.bool(*v).ok()?; }
            if let Some(v) = &self.sta_11b_rates_disabled { e.uint(9).ok()?; e.bool(*v).ok()?; }
            if let Some(v) = &self.sta_raw_rx_enabled { e.uint(10).ok()?; e.bool(*v).ok()?; }
            if let Some(v) = &self.espnow_capture { e.uint(13).ok()?; e.bool(*v).ok()?; }
            if let Some(v) = &self.nan_dw_interval { e.uint(14).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.now { e.uint(15).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.ap { e.uint(16).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.passphrase { e.uint(17).ok()?; e.bytes(v.as_bytes()).ok()?; }
            if let Some(v) = &self.uart { e.uint(18).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.ndp { e.uint(19).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.open { e.uint(24).ok()?; e.bool(*v).ok()?; }
            if let Some(v) = &self.wake_target { e.uint(25).ok()?; e.bytes(v.as_bytes()).ok()?; }
            if let Some(v) = &self.ble { e.uint(26).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.iface { e.uint(27).ok()?; e.bytes(v.as_bytes()).ok()?; }
            if let Some(v) = &self.uart_mode { e.uint(28).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.uart_baud { e.uint(29).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.uart_port { e.uint(30).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.radio_mode { e.uint(31).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.radio_frequency { e.uint(32).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.radio_bandwidth { e.uint(33).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.radio_bitrate { e.uint(34).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.radio_tx_power { e.uint(35).ok()?; e.int(i64::from(*v)).ok()?; }
            if let Some(v) = &self.radio_spreading_factor { e.uint(36).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.radio_coding_rate { e.uint(37).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.ap_ssid { e.uint(38).ok()?; e.bytes(v.as_bytes()).ok()?; }
            if let Some(v) = &self.ap_passphrase { e.uint(39).ok()?; e.bytes(v.as_bytes()).ok()?; }
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.mode = Some(read_u8(&mut d)?),
                2 => out.ssid = Some(read_text(&mut d)?),
                3 => out.bssid = Some(read_text(&mut d)?),
                4 => out.channel = Some(read_u8(&mut d)?),
                5 => out.raw_tx_rate = Some(read_u8(&mut d)?),
                6 => out.sta_driver_tx = Some(read_bool(&mut d)?),
                7 => out.sta_bssid_check_disabled = Some(read_bool(&mut d)?),
                8 => out.sta_ampdu_enabled = Some(read_bool(&mut d)?),
                9 => out.sta_11b_rates_disabled = Some(read_bool(&mut d)?),
                10 => out.sta_raw_rx_enabled = Some(read_bool(&mut d)?),
                13 => out.espnow_capture = Some(read_bool(&mut d)?),
                14 => out.nan_dw_interval = Some(read_u8(&mut d)?),
                15 => out.now = Some(read_u8(&mut d)?),
                16 => out.ap = Some(read_u8(&mut d)?),
                17 => out.passphrase = Some(read_text(&mut d)?),
                18 => out.uart = Some(read_u8(&mut d)?),
                19 => out.ndp = Some(read_u8(&mut d)?),
                24 => out.open = Some(read_bool(&mut d)?),
                25 => out.wake_target = Some(read_text(&mut d)?),
                26 => out.ble = Some(read_u8(&mut d)?),
                27 => out.iface = Some(read_text(&mut d)?),
                28 => out.uart_mode = Some(read_u8(&mut d)?),
                29 => out.uart_baud = Some(read_u32(&mut d)?),
                30 => out.uart_port = Some(read_u8(&mut d)?),
                31 => out.radio_mode = Some(read_u8(&mut d)?),
                32 => out.radio_frequency = Some(read_u32(&mut d)?),
                33 => out.radio_bandwidth = Some(read_u32(&mut d)?),
                34 => out.radio_bitrate = Some(read_u32(&mut d)?),
                35 => out.radio_tx_power = Some(read_i32(&mut d)?),
                36 => out.radio_spreading_factor = Some(read_u8(&mut d)?),
                37 => out.radio_coding_rate = Some(read_u8(&mut d)?),
                38 => out.ap_ssid = Some(read_text(&mut d)?),
                39 => out.ap_passphrase = Some(read_text(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TelemetryNanStatusResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_id: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_id: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publishing: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_pending: Option<bool>,
}

impl TaggedCbor for TelemetryNanStatusResponse {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            if let Some(v) = &self.active { e.uint(1).ok()?; e.bool(*v).ok()?; }
            if let Some(v) = &self.cluster_id { e.uint(2).ok()?; e.bytes(v).ok()?; }
            if let Some(v) = &self.sync_id { e.uint(3).ok()?; e.bytes(v).ok()?; }
            if let Some(v) = &self.publishing { e.uint(4).ok()?; e.bool(*v).ok()?; }
            if let Some(v) = &self.publish_pending { e.uint(5).ok()?; e.bool(*v).ok()?; }
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.active = Some(read_bool(&mut d)?),
                2 => out.cluster_id = Some(d.bytes().map_err(|_| "invalid byte string")?.to_vec()),
                3 => out.sync_id = Some(d.bytes().map_err(|_| "invalid byte string")?.to_vec()),
                4 => out.publishing = Some(read_bool(&mut d)?),
                5 => out.publish_pending = Some(read_bool(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TelemetryNowResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_attempted: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_accepted: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_failed: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_dispatched: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_accepted: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_rejected: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_self_echo: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_dropped: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registered_actions: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registered_drops: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_roc_body_prefix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_roc_body_len: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_invalid_drops: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_busy_drops: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_shared_ingress_drops: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_registered_body_prefix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_registered_body_len: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_busy: Option<u64>,
}

impl TaggedCbor for TelemetryNowResponse {
    fn encode_cbor(&self) -> Vec<u8> {
        let fields = [
            (1, self.tx_attempted),
            (2, self.tx_accepted),
            (3, self.tx_failed),
            (4, self.rx_dispatched),
            (5, self.rx_accepted),
            (6, self.rx_rejected),
            (7, self.rx_self_echo),
            (8, self.rx_dropped),
            (9, self.registered_actions),
            (10, self.registered_drops),
            (11, self.last_roc_body_prefix),
            (12, self.last_roc_body_len),
            (13, self.rx_invalid_drops),
            (14, self.rx_busy_drops),
            (15, self.rx_shared_ingress_drops),
            (16, self.last_registered_body_prefix),
            (17, self.last_registered_body_len),
            (18, self.tx_busy),
        ];
        encode_u64_map(&fields)
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.tx_attempted = Some(read_u64(&mut d)?),
                2 => out.tx_accepted = Some(read_u64(&mut d)?),
                3 => out.tx_failed = Some(read_u64(&mut d)?),
                4 => out.rx_dispatched = Some(read_u64(&mut d)?),
                5 => out.rx_accepted = Some(read_u64(&mut d)?),
                6 => out.rx_rejected = Some(read_u64(&mut d)?),
                7 => out.rx_self_echo = Some(read_u64(&mut d)?),
                8 => out.rx_dropped = Some(read_u64(&mut d)?),
                9 => out.registered_actions = Some(read_u64(&mut d)?),
                10 => out.registered_drops = Some(read_u64(&mut d)?),
                11 => out.last_roc_body_prefix = Some(read_u64(&mut d)?),
                12 => out.last_roc_body_len = Some(read_u64(&mut d)?),
                13 => out.rx_invalid_drops = Some(read_u64(&mut d)?),
                14 => out.rx_busy_drops = Some(read_u64(&mut d)?),
                15 => out.rx_shared_ingress_drops = Some(read_u64(&mut d)?),
                16 => out.last_registered_body_prefix = Some(read_u64(&mut d)?),
                17 => out.last_registered_body_len = Some(read_u64(&mut d)?),
                18 => out.tx_busy = Some(read_u64(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TelemetryNanResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beacons: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdfs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub followups_rx: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub followups_queued: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub followups_sent: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub followups_dropped: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_info_matched: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_info_enqueued: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_info_dropped: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_info_dispatched: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_publish_attempted: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_publish_sent: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_publish_dropped: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_discovery_queued: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_discovery_sent: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_discovery_dropped: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dw8_radio_stop_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dw8_radio_resume_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dw8_awake_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sdf_after_beacon_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sdf_frame_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sdf_source_le: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub small_sdf_max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub small_sdf_max_source_le: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_sdf_queued: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_sdf_rejected: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_sdf_tx_attempted: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_sdf_tx_accepted: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_sdf_completed: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_sdf_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub light_sleep_attempts: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub light_sleep_entries: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub light_sleep_skipped: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sleep_requested_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sleep_duration_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_frame_after_wake_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_beacon_after_wake_us: Option<u64>,
}

impl TaggedCbor for TelemetryNanResponse {
    fn encode_cbor(&self) -> Vec<u8> {
        let fields = [
            (1, self.beacons),
            (2, self.sdfs),
            (3, self.followups_rx),
            (4, self.followups_queued),
            (5, self.followups_sent),
            (6, self.followups_dropped),
            (7, self.service_info_matched),
            (8, self.service_info_enqueued),
            (9, self.service_info_dropped),
            (10, self.service_info_dispatched),
            (11, self.active_publish_attempted),
            (12, self.active_publish_sent),
            (13, self.active_publish_dropped),
            (14, self.active_discovery_queued),
            (15, self.active_discovery_sent),
            (16, self.active_discovery_dropped),
            (17, self.dw8_radio_stop_us),
            (18, self.dw8_radio_resume_us),
            (19, self.dw8_awake_us),
            (20, self.last_sdf_after_beacon_us),
            (21, self.last_sdf_frame_bytes),
            (22, self.last_sdf_source_le),
            (23, self.small_sdf_max_bytes),
            (24, self.small_sdf_max_source_le),
            (25, self.pending_sdf_queued),
            (26, self.pending_sdf_rejected),
            (27, self.pending_sdf_tx_attempted),
            (28, self.pending_sdf_tx_accepted),
            (29, self.pending_sdf_completed),
            (30, self.pending_sdf_count),
            (31, self.light_sleep_attempts),
            (32, self.light_sleep_entries),
            (33, self.light_sleep_skipped),
            (34, self.last_sleep_requested_us),
            (35, self.last_sleep_duration_us),
            (36, self.first_frame_after_wake_us),
            (37, self.first_beacon_after_wake_us),
        ];
        encode_u64_map(&fields)
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.beacons = Some(read_u64(&mut d)?),
                2 => out.sdfs = Some(read_u64(&mut d)?),
                3 => out.followups_rx = Some(read_u64(&mut d)?),
                4 => out.followups_queued = Some(read_u64(&mut d)?),
                5 => out.followups_sent = Some(read_u64(&mut d)?),
                6 => out.followups_dropped = Some(read_u64(&mut d)?),
                7 => out.service_info_matched = Some(read_u64(&mut d)?),
                8 => out.service_info_enqueued = Some(read_u64(&mut d)?),
                9 => out.service_info_dropped = Some(read_u64(&mut d)?),
                10 => out.service_info_dispatched = Some(read_u64(&mut d)?),
                11 => out.active_publish_attempted = Some(read_u64(&mut d)?),
                12 => out.active_publish_sent = Some(read_u64(&mut d)?),
                13 => out.active_publish_dropped = Some(read_u64(&mut d)?),
                14 => out.active_discovery_queued = Some(read_u64(&mut d)?),
                15 => out.active_discovery_sent = Some(read_u64(&mut d)?),
                16 => out.active_discovery_dropped = Some(read_u64(&mut d)?),
                17 => out.dw8_radio_stop_us = Some(read_u64(&mut d)?),
                18 => out.dw8_radio_resume_us = Some(read_u64(&mut d)?),
                19 => out.dw8_awake_us = Some(read_u64(&mut d)?),
                20 => out.last_sdf_after_beacon_us = Some(read_u64(&mut d)?),
                21 => out.last_sdf_frame_bytes = Some(read_u64(&mut d)?),
                22 => out.last_sdf_source_le = Some(read_u64(&mut d)?),
                23 => out.small_sdf_max_bytes = Some(read_u64(&mut d)?),
                24 => out.small_sdf_max_source_le = Some(read_u64(&mut d)?),
                25 => out.pending_sdf_queued = Some(read_u64(&mut d)?),
                26 => out.pending_sdf_rejected = Some(read_u64(&mut d)?),
                27 => out.pending_sdf_tx_attempted = Some(read_u64(&mut d)?),
                28 => out.pending_sdf_tx_accepted = Some(read_u64(&mut d)?),
                29 => out.pending_sdf_completed = Some(read_u64(&mut d)?),
                30 => out.pending_sdf_count = Some(read_u64(&mut d)?),
                31 => out.light_sleep_attempts = Some(read_u64(&mut d)?),
                32 => out.light_sleep_entries = Some(read_u64(&mut d)?),
                33 => out.light_sleep_skipped = Some(read_u64(&mut d)?),
                34 => out.last_sleep_requested_us = Some(read_u64(&mut d)?),
                35 => out.last_sleep_duration_us = Some(read_u64(&mut d)?),
                36 => out.first_frame_after_wake_us = Some(read_u64(&mut d)?),
                37 => out.first_beacon_after_wake_us = Some(read_u64(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TelemetryUdp6Response {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_frames: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_queue_drops: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_invalid: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_delivered: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ndp_advertisements: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_failures: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_tx_completions: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_tx_completion_failures: Option<u64>,
}

impl TaggedCbor for TelemetryUdp6Response {
    fn encode_cbor(&self) -> Vec<u8> {
        let fields = [
            (1, self.rx_frames),
            (2, self.rx_queue_drops),
            (3, self.rx_invalid),
            (4, self.udp_delivered),
            (5, self.ndp_advertisements),
            (6, self.tx_failures),
            (7, self.raw_tx_completions),
            (8, self.raw_tx_completion_failures),
        ];
        encode_u64_map(&fields)
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.rx_frames = Some(read_u64(&mut d)?),
                2 => out.rx_queue_drops = Some(read_u64(&mut d)?),
                3 => out.rx_invalid = Some(read_u64(&mut d)?),
                4 => out.udp_delivered = Some(read_u64(&mut d)?),
                5 => out.ndp_advertisements = Some(read_u64(&mut d)?),
                6 => out.tx_failures = Some(read_u64(&mut d)?),
                7 => out.raw_tx_completions = Some(read_u64(&mut d)?),
                8 => out.raw_tx_completion_failures = Some(read_u64(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

fn encode_u64_map(fields: &[(u64, Option<u64>)]) -> Vec<u8> {
    encode_with_growth(|out| {
        let mut e = Encoder::from_slice(out);
        e.begin_tagged().ok()?;
        for (tag, value) in fields {
            if let Some(v) = value {
                e.uint(*tag).ok()?;
                e.uint(*v).ok()?;
            }
        }
        e.end().ok()?;
        Some(e.len())
    })
}

/// One `WifiLink` row (`peer_mac` tag `3` is encoded as a CBOR byte string).
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct WifiLink {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_mac: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_packets: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_packets: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_tx_retries: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_tx_failed: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_dropped: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_airtime_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_airtime_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_dbm: Option<i8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_avg_dbm: Option<i8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ack_signal_dbm: Option<i8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ack_signal_avg_dbm: Option<i8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_bitrate_kbit_s: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_bitrate_kbit_s: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_throughput_kbit_s: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_rx_frames: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_rx_drops: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_rx_invalid: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_udp_delivered: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_ndp_advertisements: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_tx_failures: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_tx_completion_failures: Option<u64>,
}

impl From<&dmesh_rawnan::raw_wifi::WifiLinkMetrics> for WifiLink {
    fn from(link: &dmesh_rawnan::raw_wifi::WifiLinkMetrics) -> Self {
        Self {
            schema_version: Some(link.schema_version),
            peer_mac: link.peer_mac.map(|mac| mac.to_vec()),
            interface_index: link.interface_index,
            rx_bytes: link.rx_bytes,
            tx_bytes: link.tx_bytes,
            rx_packets: link.rx_packets,
            tx_packets: link.tx_packets,
            mac_tx_retries: link.mac_tx_retries,
            mac_tx_failed: link.mac_tx_failed,
            rx_dropped: link.rx_dropped,
            rx_airtime_us: link.rx_airtime_us,
            tx_airtime_us: link.tx_airtime_us,
            signal_dbm: link.signal_dbm,
            signal_avg_dbm: link.signal_avg_dbm,
            ack_signal_dbm: link.ack_signal_dbm,
            ack_signal_avg_dbm: link.ack_signal_avg_dbm,
            rx_bitrate_kbit_s: link.rx_bitrate_kbit_s,
            tx_bitrate_kbit_s: link.tx_bitrate_kbit_s,
            expected_throughput_kbit_s: link.expected_throughput_kbit_s,
            bearer_rx_frames: link.bearer_rx_frames,
            bearer_rx_drops: link.bearer_rx_drops,
            bearer_rx_invalid: link.bearer_rx_invalid,
            bearer_udp_delivered: link.bearer_udp_delivered,
            bearer_ndp_advertisements: link.bearer_ndp_advertisements,
            bearer_tx_failures: link.bearer_tx_failures,
            raw_tx_completion_failures: link.raw_tx_completion_failures,
        }
    }
}

impl WifiLink {
    fn write_fields(&self, e: &mut Encoder<SliceSink<'_>>) -> Option<()> {
        if let Some(v) = &self.schema_version { e.uint(1).ok()?; e.uint(u64::from(*v)).ok()?; }
        if let Some(v) = &self.interface_index { e.uint(2).ok()?; e.uint(u64::from(*v)).ok()?; }
        if let Some(v) = &self.peer_mac { e.uint(3).ok()?; e.bytes(v).ok()?; }
        if let Some(v) = &self.rx_bytes { e.uint(4).ok()?; e.uint(*v).ok()?; }
        if let Some(v) = &self.tx_bytes { e.uint(5).ok()?; e.uint(*v).ok()?; }
        if let Some(v) = &self.rx_packets { e.uint(6).ok()?; e.uint(*v).ok()?; }
        if let Some(v) = &self.tx_packets { e.uint(7).ok()?; e.uint(*v).ok()?; }
        if let Some(v) = &self.mac_tx_retries { e.uint(8).ok()?; e.uint(*v).ok()?; }
        if let Some(v) = &self.mac_tx_failed { e.uint(9).ok()?; e.uint(*v).ok()?; }
        if let Some(v) = &self.rx_dropped { e.uint(10).ok()?; e.uint(*v).ok()?; }
        if let Some(v) = &self.rx_airtime_us { e.uint(11).ok()?; e.uint(*v).ok()?; }
        if let Some(v) = &self.tx_airtime_us { e.uint(12).ok()?; e.uint(*v).ok()?; }
        if let Some(v) = &self.signal_dbm { e.uint(13).ok()?; e.int(i64::from(*v)).ok()?; }
        if let Some(v) = &self.signal_avg_dbm { e.uint(14).ok()?; e.int(i64::from(*v)).ok()?; }
        if let Some(v) = &self.ack_signal_dbm { e.uint(15).ok()?; e.int(i64::from(*v)).ok()?; }
        if let Some(v) = &self.ack_signal_avg_dbm { e.uint(16).ok()?; e.int(i64::from(*v)).ok()?; }
        if let Some(v) = &self.rx_bitrate_kbit_s { e.uint(17).ok()?; e.uint(*v).ok()?; }
        if let Some(v) = &self.tx_bitrate_kbit_s { e.uint(18).ok()?; e.uint(*v).ok()?; }
        if let Some(v) = &self.expected_throughput_kbit_s { e.uint(19).ok()?; e.uint(*v).ok()?; }
        if let Some(v) = &self.bearer_rx_frames { e.uint(20).ok()?; e.uint(*v).ok()?; }
        if let Some(v) = &self.bearer_rx_drops { e.uint(21).ok()?; e.uint(*v).ok()?; }
        if let Some(v) = &self.bearer_rx_invalid { e.uint(22).ok()?; e.uint(*v).ok()?; }
        if let Some(v) = &self.bearer_udp_delivered { e.uint(23).ok()?; e.uint(*v).ok()?; }
        if let Some(v) = &self.bearer_ndp_advertisements { e.uint(24).ok()?; e.uint(*v).ok()?; }
        if let Some(v) = &self.bearer_tx_failures { e.uint(25).ok()?; e.uint(*v).ok()?; }
        if let Some(v) = &self.raw_tx_completion_failures { e.uint(26).ok()?; e.uint(*v).ok()?; }
        Some(())
    }

    fn read_field(&mut self, tag: u64, d: &mut Decoder<'_>) -> Result<bool, String> {
        match tag {
            1 => self.schema_version = Some(read_u8(d)?),
            2 => self.interface_index = Some(read_u32(d)?),
            3 => self.peer_mac = Some(d.bytes().map_err(|_| "invalid byte string")?.to_vec()),
            4 => self.rx_bytes = Some(read_u64(d)?),
            5 => self.tx_bytes = Some(read_u64(d)?),
            6 => self.rx_packets = Some(read_u64(d)?),
            7 => self.tx_packets = Some(read_u64(d)?),
            8 => self.mac_tx_retries = Some(read_u64(d)?),
            9 => self.mac_tx_failed = Some(read_u64(d)?),
            10 => self.rx_dropped = Some(read_u64(d)?),
            11 => self.rx_airtime_us = Some(read_u64(d)?),
            12 => self.tx_airtime_us = Some(read_u64(d)?),
            13 => self.signal_dbm = Some(read_i8(d)?),
            14 => self.signal_avg_dbm = Some(read_i8(d)?),
            15 => self.ack_signal_dbm = Some(read_i8(d)?),
            16 => self.ack_signal_avg_dbm = Some(read_i8(d)?),
            17 => self.rx_bitrate_kbit_s = Some(read_u64(d)?),
            18 => self.tx_bitrate_kbit_s = Some(read_u64(d)?),
            19 => self.expected_throughput_kbit_s = Some(read_u64(d)?),
            20 => self.bearer_rx_frames = Some(read_u64(d)?),
            21 => self.bearer_rx_drops = Some(read_u64(d)?),
            22 => self.bearer_rx_invalid = Some(read_u64(d)?),
            23 => self.bearer_udp_delivered = Some(read_u64(d)?),
            24 => self.bearer_ndp_advertisements = Some(read_u64(d)?),
            25 => self.bearer_tx_failures = Some(read_u64(d)?),
            26 => self.raw_tx_completion_failures = Some(read_u64(d)?),
            _ => return Ok(false),
        }
        Ok(true)
    }
}

impl TaggedCbor for WifiLink {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            self.write_fields(&mut e)?;
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            let tag = d.uint().map_err(|_| "invalid field tag")?;
            if !out.read_field(tag, &mut d)? {
                d.skip().map_err(|_| "invalid value")?;
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TelemetryWifiLinkResponse {
    #[serde(flatten)]
    pub summary: WifiLink,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Vec<WifiLink>>,
}

impl TaggedCbor for TelemetryWifiLinkResponse {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            self.summary.write_fields(&mut e)?;
            if let Some(links) = &self.links {
                e.uint(27).ok()?;
                e.begin_list().ok()?;
                for item in links {
                    e.encoded_value(&item.encode_cbor()).ok()?;
                }
                e.end().ok()?;
            }
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            let tag = d.uint().map_err(|_| "invalid field tag")?;
            if tag == 27 {
                d.begin_list().map_err(|_| "not a CBOR array")?;
                let mut items = Vec::new();
                while !d.at_container_end() {
                    let start = d.position();
                    d.skip().map_err(|_| "invalid row")?;
                    items.push(WifiLink::decode_cbor(&input[start..d.position()])?);
                }
                out.links = Some(items);
            } else if !out.summary.read_field(tag, &mut d)? {
                d.skip().map_err(|_| "invalid value")?;
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TelemetryQuicResponse {
    pub live_associations: u64,
    pub received_packets: u64,
    pub sent_packets: u64,
    pub received_stream_packets: u64,
    pub received_control_packets: u64,
    pub sent_stream_packets: u64,
    pub sent_control_packets: u64,
    pub duplicate_packets: u64,
    pub out_of_order_packets: u64,
    pub inferred_missing_packets: u64,
    pub retransmitted_packets: u64,
    pub loss_events: u64,
    pub submission_failures: u64,
}

impl TaggedCbor for TelemetryQuicResponse {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            e.uint(1).ok()?; e.uint(self.live_associations).ok()?;
            e.uint(2).ok()?; e.uint(self.received_packets).ok()?;
            e.uint(3).ok()?; e.uint(self.sent_packets).ok()?;
            e.uint(4).ok()?; e.uint(self.received_stream_packets).ok()?;
            e.uint(5).ok()?; e.uint(self.received_control_packets).ok()?;
            e.uint(6).ok()?; e.uint(self.sent_stream_packets).ok()?;
            e.uint(7).ok()?; e.uint(self.sent_control_packets).ok()?;
            e.uint(8).ok()?; e.uint(self.duplicate_packets).ok()?;
            e.uint(9).ok()?; e.uint(self.out_of_order_packets).ok()?;
            e.uint(10).ok()?; e.uint(self.inferred_missing_packets).ok()?;
            e.uint(11).ok()?; e.uint(self.retransmitted_packets).ok()?;
            e.uint(12).ok()?; e.uint(self.loss_events).ok()?;
            e.uint(13).ok()?; e.uint(self.submission_failures).ok()?;
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        let mut seen = [false; 13];
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => { out.live_associations = read_u64(&mut d)?; seen[0] = true; }
                2 => { out.received_packets = read_u64(&mut d)?; seen[1] = true; }
                3 => { out.sent_packets = read_u64(&mut d)?; seen[2] = true; }
                4 => { out.received_stream_packets = read_u64(&mut d)?; seen[3] = true; }
                5 => { out.received_control_packets = read_u64(&mut d)?; seen[4] = true; }
                6 => { out.sent_stream_packets = read_u64(&mut d)?; seen[5] = true; }
                7 => { out.sent_control_packets = read_u64(&mut d)?; seen[6] = true; }
                8 => { out.duplicate_packets = read_u64(&mut d)?; seen[7] = true; }
                9 => { out.out_of_order_packets = read_u64(&mut d)?; seen[8] = true; }
                10 => { out.inferred_missing_packets = read_u64(&mut d)?; seen[9] = true; }
                11 => { out.retransmitted_packets = read_u64(&mut d)?; seen[10] = true; }
                12 => { out.loss_events = read_u64(&mut d)?; seen[11] = true; }
                13 => { out.submission_failures = read_u64(&mut d)?; seen[12] = true; }
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        if seen.iter().any(|s| !*s) {
            return Err("missing required TelemetryQuicResponse field".to_owned());
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct QuicAssociation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub association: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received_packets: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_packets: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retransmitted_packets: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss_events: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submission_failures: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_in_flight: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_max_data: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_sent_data: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub largest_acked_by_peer: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streams_local_active: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streams_peer_active: Option<u64>,
}

impl TaggedCbor for QuicAssociation {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            if let Some(v) = &self.association { e.uint(1).ok()?; e.uint(*v).ok()?; }
            if let Some(v) = &self.bearer { e.uint(2).ok()?; e.bytes(v.as_bytes()).ok()?; }
            if let Some(v) = &self.peer { e.uint(3).ok()?; e.bytes(v.as_bytes()).ok()?; }
            if let Some(v) = &self.received_packets { e.uint(4).ok()?; e.uint(*v).ok()?; }
            if let Some(v) = &self.sent_packets { e.uint(5).ok()?; e.uint(*v).ok()?; }
            if let Some(v) = &self.retransmitted_packets { e.uint(6).ok()?; e.uint(*v).ok()?; }
            if let Some(v) = &self.loss_events { e.uint(7).ok()?; e.uint(*v).ok()?; }
            if let Some(v) = &self.submission_failures { e.uint(8).ok()?; e.uint(*v).ok()?; }
            if let Some(v) = &self.bytes_in_flight { e.uint(9).ok()?; e.uint(*v).ok()?; }
            if let Some(v) = &self.peer_max_data { e.uint(10).ok()?; e.uint(*v).ok()?; }
            if let Some(v) = &self.peer_sent_data { e.uint(11).ok()?; e.uint(*v).ok()?; }
            if let Some(v) = &self.largest_acked_by_peer { e.uint(12).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.streams_local_active { e.uint(13).ok()?; e.uint(*v).ok()?; }
            if let Some(v) = &self.streams_peer_active { e.uint(14).ok()?; e.uint(*v).ok()?; }
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.association = Some(read_u64(&mut d)?),
                2 => out.bearer = Some(read_text(&mut d)?),
                3 => out.peer = Some(read_text(&mut d)?),
                4 => out.received_packets = Some(read_u64(&mut d)?),
                5 => out.sent_packets = Some(read_u64(&mut d)?),
                6 => out.retransmitted_packets = Some(read_u64(&mut d)?),
                7 => out.loss_events = Some(read_u64(&mut d)?),
                8 => out.submission_failures = Some(read_u64(&mut d)?),
                9 => out.bytes_in_flight = Some(read_u64(&mut d)?),
                10 => out.peer_max_data = Some(read_u64(&mut d)?),
                11 => out.peer_sent_data = Some(read_u64(&mut d)?),
                12 => out.largest_acked_by_peer = Some(read_u32(&mut d)?),
                13 => out.streams_local_active = Some(read_u64(&mut d)?),
                14 => out.streams_peer_active = Some(read_u64(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TelemetryQuicAssociationsResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub associations: Option<Vec<QuicAssociation>>,
}

impl TaggedCbor for TelemetryQuicAssociationsResponse {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            if let Some(items) = &self.associations {
                e.uint(1).ok()?;
                e.begin_list().ok()?;
                for item in items {
                    e.encoded_value(&item.encode_cbor()).ok()?;
                }
                e.end().ok()?;
            }
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => {
                    d.begin_list().map_err(|_| "not a CBOR array")?;
                    let mut items = Vec::new();
                    while !d.at_container_end() {
                        let start = d.position();
                        d.skip().map_err(|_| "invalid row")?;
                        items.push(QuicAssociation::decode_cbor(&input[start..d.position()])?);
                    }
                    out.associations = Some(items);
                }
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct BearerCounters {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_submitted: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_accepted: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_failed: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_busy: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_packets: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_rejected: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_dropped: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_depth: Option<u32>,
}

impl TaggedCbor for BearerCounters {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            if let Some(v) = &self.name { e.uint(1).ok()?; e.bytes(v.as_bytes()).ok()?; }
            if let Some(v) = &self.state { e.uint(2).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.tx_submitted { e.uint(3).ok()?; e.uint(*v).ok()?; }
            if let Some(v) = &self.tx_accepted { e.uint(4).ok()?; e.uint(*v).ok()?; }
            if let Some(v) = &self.tx_failed { e.uint(5).ok()?; e.uint(*v).ok()?; }
            if let Some(v) = &self.tx_busy { e.uint(6).ok()?; e.uint(*v).ok()?; }
            if let Some(v) = &self.rx_packets { e.uint(7).ok()?; e.uint(*v).ok()?; }
            if let Some(v) = &self.rx_rejected { e.uint(8).ok()?; e.uint(*v).ok()?; }
            if let Some(v) = &self.rx_dropped { e.uint(9).ok()?; e.uint(*v).ok()?; }
            if let Some(v) = &self.queue_depth { e.uint(10).ok()?; e.uint(u64::from(*v)).ok()?; }
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.name = Some(read_text(&mut d)?),
                2 => out.state = Some(read_u8(&mut d)?),
                3 => out.tx_submitted = Some(read_u64(&mut d)?),
                4 => out.tx_accepted = Some(read_u64(&mut d)?),
                5 => out.tx_failed = Some(read_u64(&mut d)?),
                6 => out.tx_busy = Some(read_u64(&mut d)?),
                7 => out.rx_packets = Some(read_u64(&mut d)?),
                8 => out.rx_rejected = Some(read_u64(&mut d)?),
                9 => out.rx_dropped = Some(read_u64(&mut d)?),
                10 => out.queue_depth = Some(read_u32(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TelemetryBearersResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearers: Option<Vec<BearerCounters>>,
}

impl TaggedCbor for TelemetryBearersResponse {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            if let Some(items) = &self.bearers {
                e.uint(1).ok()?;
                e.begin_list().ok()?;
                for item in items {
                    e.encoded_value(&item.encode_cbor()).ok()?;
                }
                e.end().ok()?;
            }
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => {
                    d.begin_list().map_err(|_| "not a CBOR array")?;
                    let mut items = Vec::new();
                    while !d.at_container_end() {
                        let start = d.position();
                        d.skip().map_err(|_| "invalid row")?;
                        items.push(BearerCounters::decode_cbor(&input[start..d.position()])?);
                    }
                    out.bearers = Some(items);
                }
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TelemetryMemoryResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packet_slots: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packet_slots_available: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packet_drops: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_stack_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_running: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_starts: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_create_failures: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_stack_min_free_words: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free_internal_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_free_internal_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub largest_internal_block_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_rss_bytes: Option<u64>,
}

impl TaggedCbor for TelemetryMemoryResponse {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            if let Some(v) = &self.packet_slots { e.uint(1).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.packet_slots_available { e.uint(2).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.packet_drops { e.uint(3).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.worker_stack_bytes { e.uint(4).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.worker_running { e.uint(5).ok()?; e.bool(*v).ok()?; }
            if let Some(v) = &self.worker_starts { e.uint(6).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.worker_create_failures { e.uint(7).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.worker_stack_min_free_words { e.uint(8).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.free_internal_bytes { e.uint(9).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.min_free_internal_bytes { e.uint(10).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.largest_internal_block_bytes { e.uint(11).ok()?; e.uint(u64::from(*v)).ok()?; }
            if let Some(v) = &self.process_rss_bytes { e.uint(12).ok()?; e.uint(*v).ok()?; }
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.packet_slots = Some(read_u32(&mut d)?),
                2 => out.packet_slots_available = Some(read_u32(&mut d)?),
                3 => out.packet_drops = Some(read_u32(&mut d)?),
                4 => out.worker_stack_bytes = Some(read_u32(&mut d)?),
                5 => out.worker_running = Some(read_bool(&mut d)?),
                6 => out.worker_starts = Some(read_u32(&mut d)?),
                7 => out.worker_create_failures = Some(read_u32(&mut d)?),
                8 => out.worker_stack_min_free_words = Some(read_u32(&mut d)?),
                9 => out.free_internal_bytes = Some(read_u32(&mut d)?),
                10 => out.min_free_internal_bytes = Some(read_u32(&mut d)?),
                11 => out.largest_internal_block_bytes = Some(read_u32(&mut d)?),
                12 => out.process_rss_bytes = Some(read_u64(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

fn enc_str(e: &mut Encoder<SliceSink<'_>>, tag: u64, value: &Option<String>) -> Option<()> {
    if let Some(v) = value {
        e.uint(tag).ok()?;
        e.bytes(v.as_bytes()).ok()?;
    }
    Some(())
}

fn enc_u64(e: &mut Encoder<SliceSink<'_>>, tag: u64, value: Option<u64>) -> Option<()> {
    if let Some(v) = value {
        e.uint(tag).ok()?;
        e.uint(v).ok()?;
    }
    Some(())
}

fn enc_i64(e: &mut Encoder<SliceSink<'_>>, tag: u64, value: Option<i64>) -> Option<()> {
    if let Some(v) = value {
        e.uint(tag).ok()?;
        e.int(v).ok()?;
    }
    Some(())
}

fn enc_bool(e: &mut Encoder<SliceSink<'_>>, tag: u64, value: Option<bool>) -> Option<()> {
    if let Some(v) = value {
        e.uint(tag).ok()?;
        e.bool(v).ok()?;
    }
    Some(())
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct BssidCandidate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freq_mhz: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rssi_dbm: Option<i8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seen_ms_ago: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<bool>,
}

impl TaggedCbor for BssidCandidate {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            enc_str(&mut e, 1, &self.bssid)?;
            enc_str(&mut e, 2, &self.ssid)?;
            enc_u64(&mut e, 3, self.freq_mhz.map(u64::from))?;
            enc_u64(&mut e, 4, self.channel.map(u64::from))?;
            enc_i64(&mut e, 5, self.rssi_dbm.map(i64::from))?;
            enc_u64(&mut e, 6, self.seen_ms_ago.map(u64::from))?;
            enc_bool(&mut e, 7, self.current)?;
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.bssid = Some(read_text(&mut d)?),
                2 => out.ssid = Some(read_text(&mut d)?),
                3 => out.freq_mhz = Some(read_u32(&mut d)?),
                4 => out.channel = Some(read_u8(&mut d)?),
                5 => out.rssi_dbm = Some(read_i8(&mut d)?),
                6 => out.seen_ms_ago = Some(read_u32(&mut d)?),
                7 => out.current = Some(read_bool(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct NetStatusRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iface: Option<String>,
}

impl TaggedCbor for NetStatusRequest {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            enc_str(&mut e, 1, &self.iface)?;
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.iface = Some(read_text(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct NetStatusResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freq_mhz: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rssi_dbm: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub power_save: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_local_v6: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_v4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_index: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roam_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_roam_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ap_iface: Option<String>,
}

impl TaggedCbor for NetStatusResponse {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            enc_str(&mut e, 1, &self.iface)?;
            enc_str(&mut e, 2, &self.state)?;
            enc_str(&mut e, 3, &self.ssid)?;
            enc_str(&mut e, 4, &self.bssid)?;
            enc_u64(&mut e, 5, self.freq_mhz.map(u64::from))?;
            enc_u64(&mut e, 6, self.channel.map(u64::from))?;
            enc_i64(&mut e, 7, self.rssi_dbm.map(i64::from))?;
            enc_bool(&mut e, 8, self.power_save)?;
            enc_str(&mut e, 9, &self.link_local_v6)?;
            enc_str(&mut e, 10, &self.ipv4)?;
            enc_str(&mut e, 11, &self.gateway_v4)?;
            enc_str(&mut e, 12, &self.hostname)?;
            enc_u64(&mut e, 13, self.host_index.map(u64::from))?;
            enc_bool(&mut e, 14, self.fallback_active)?;
            enc_bool(&mut e, 15, self.roam_enabled)?;
            enc_str(&mut e, 16, &self.last_roam_reason)?;
            enc_str(&mut e, 17, &self.ap_iface)?;
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.iface = Some(read_text(&mut d)?),
                2 => out.state = Some(read_text(&mut d)?),
                3 => out.ssid = Some(read_text(&mut d)?),
                4 => out.bssid = Some(read_text(&mut d)?),
                5 => out.freq_mhz = Some(read_u32(&mut d)?),
                6 => out.channel = Some(read_u8(&mut d)?),
                7 => out.rssi_dbm = Some(read_i32(&mut d)?),
                8 => out.power_save = Some(read_bool(&mut d)?),
                9 => out.link_local_v6 = Some(read_text(&mut d)?),
                10 => out.ipv4 = Some(read_text(&mut d)?),
                11 => out.gateway_v4 = Some(read_text(&mut d)?),
                12 => out.hostname = Some(read_text(&mut d)?),
                13 => out.host_index = Some(read_u16(&mut d)?),
                14 => out.fallback_active = Some(read_bool(&mut d)?),
                15 => out.roam_enabled = Some(read_bool(&mut d)?),
                16 => out.last_roam_reason = Some(read_text(&mut d)?),
                17 => out.ap_iface = Some(read_text(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct NetBssidCheckRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fresh: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub force: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_delta_dbm: Option<u8>,
}

impl TaggedCbor for NetBssidCheckRequest {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            enc_str(&mut e, 1, &self.iface)?;
            enc_str(&mut e, 2, &self.ssid)?;
            enc_bool(&mut e, 3, self.fresh)?;
            enc_bool(&mut e, 4, self.apply)?;
            enc_bool(&mut e, 5, self.force)?;
            enc_u64(&mut e, 6, self.min_delta_dbm.map(u64::from))?;
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.iface = Some(read_text(&mut d)?),
                2 => out.ssid = Some(read_text(&mut d)?),
                3 => out.fresh = Some(read_bool(&mut d)?),
                4 => out.apply = Some(read_bool(&mut d)?),
                5 => out.force = Some(read_bool(&mut d)?),
                6 => out.min_delta_dbm = Some(read_u8(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct NetBssidCheckResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_bssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_rssi_dbm: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub best_bssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub best_rssi_dbm: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub best_freq_mhz: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub should_switch: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub switched: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidates: Option<Vec<BssidCandidate>>,
}

impl TaggedCbor for NetBssidCheckResponse {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            enc_str(&mut e, 1, &self.ssid)?;
            enc_str(&mut e, 2, &self.current_bssid)?;
            enc_i64(&mut e, 3, self.current_rssi_dbm.map(i64::from))?;
            enc_str(&mut e, 4, &self.best_bssid)?;
            enc_i64(&mut e, 5, self.best_rssi_dbm.map(i64::from))?;
            enc_u64(&mut e, 6, self.best_freq_mhz.map(u64::from))?;
            enc_u64(&mut e, 7, self.candidate_count.map(u64::from))?;
            enc_bool(&mut e, 8, self.should_switch)?;
            enc_bool(&mut e, 9, self.switched)?;
            enc_str(&mut e, 10, &self.reason)?;
            if let Some(items) = &self.candidates {
                e.uint(11).ok()?;
                e.begin_list().ok()?;
                for item in items {
                    e.encoded_value(&item.encode_cbor()).ok()?;
                }
                e.end().ok()?;
            }
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.ssid = Some(read_text(&mut d)?),
                2 => out.current_bssid = Some(read_text(&mut d)?),
                3 => out.current_rssi_dbm = Some(read_i32(&mut d)?),
                4 => out.best_bssid = Some(read_text(&mut d)?),
                5 => out.best_rssi_dbm = Some(read_i32(&mut d)?),
                6 => out.best_freq_mhz = Some(read_u32(&mut d)?),
                7 => out.candidate_count = Some(read_u32(&mut d)?),
                8 => out.should_switch = Some(read_bool(&mut d)?),
                9 => out.switched = Some(read_bool(&mut d)?),
                10 => out.reason = Some(read_text(&mut d)?),
                11 => {
                    d.begin_list().map_err(|_| "not a CBOR array")?;
                    let mut items = Vec::new();
                    while !d.at_container_end() {
                        let start = d.position();
                        d.skip().map_err(|_| "invalid row")?;
                        items.push(BssidCandidate::decode_cbor(&input[start..d.position()])?);
                    }
                    out.candidates = Some(items);
                }
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct NetBssidSwitchRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clear_pin: Option<bool>,
}

impl TaggedCbor for NetBssidSwitchRequest {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            enc_str(&mut e, 1, &self.iface)?;
            enc_str(&mut e, 2, &self.bssid)?;
            enc_str(&mut e, 3, &self.ssid)?;
            enc_bool(&mut e, 4, self.pin)?;
            enc_bool(&mut e, 5, self.clear_pin)?;
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.iface = Some(read_text(&mut d)?),
                2 => out.bssid = Some(read_text(&mut d)?),
                3 => out.ssid = Some(read_text(&mut d)?),
                4 => out.pin = Some(read_bool(&mut d)?),
                5 => out.clear_pin = Some(read_bool(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct NetBssidSwitchResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_bssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freq_mhz: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rssi_dbm: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub power_save: Option<bool>,
}

impl TaggedCbor for NetBssidSwitchResponse {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            enc_bool(&mut e, 1, self.ok)?;
            enc_str(&mut e, 2, &self.previous_bssid)?;
            enc_str(&mut e, 3, &self.bssid)?;
            enc_u64(&mut e, 4, self.freq_mhz.map(u64::from))?;
            enc_u64(&mut e, 5, self.channel.map(u64::from))?;
            enc_i64(&mut e, 6, self.rssi_dbm.map(i64::from))?;
            enc_bool(&mut e, 7, self.power_save)?;
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.ok = Some(read_bool(&mut d)?),
                2 => out.previous_bssid = Some(read_text(&mut d)?),
                3 => out.bssid = Some(read_text(&mut d)?),
                4 => out.freq_mhz = Some(read_u32(&mut d)?),
                5 => out.channel = Some(read_u8(&mut d)?),
                6 => out.rssi_dbm = Some(read_i32(&mut d)?),
                7 => out.power_save = Some(read_bool(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct NetReconcileRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_fallback: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefer_ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clear_override: Option<bool>,
}

impl TaggedCbor for NetReconcileRequest {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            enc_str(&mut e, 1, &self.iface)?;
            enc_bool(&mut e, 2, self.allow_fallback)?;
            enc_str(&mut e, 3, &self.prefer_ssid)?;
            enc_bool(&mut e, 4, self.clear_override)?;
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.iface = Some(read_text(&mut d)?),
                2 => out.allow_fallback = Some(read_bool(&mut d)?),
                3 => out.prefer_ssid = Some(read_text(&mut d)?),
                4 => out.clear_override = Some(read_bool(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct NetReconcileResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_local_v6: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_active: Option<bool>,
}

impl TaggedCbor for NetReconcileResponse {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            enc_str(&mut e, 1, &self.state)?;
            enc_str(&mut e, 2, &self.ssid)?;
            enc_str(&mut e, 3, &self.bssid)?;
            enc_u64(&mut e, 4, self.channel.map(u64::from))?;
            enc_str(&mut e, 5, &self.link_local_v6)?;
            enc_str(&mut e, 6, &self.ipv4)?;
            enc_bool(&mut e, 7, self.fallback_active)?;
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.state = Some(read_text(&mut d)?),
                2 => out.ssid = Some(read_text(&mut d)?),
                3 => out.bssid = Some(read_text(&mut d)?),
                4 => out.channel = Some(read_u8(&mut d)?),
                5 => out.link_local_v6 = Some(read_text(&mut d)?),
                6 => out.ipv4 = Some(read_text(&mut d)?),
                7 => out.fallback_active = Some(read_bool(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct NetPowerSaveRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

impl TaggedCbor for NetPowerSaveRequest {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            enc_str(&mut e, 1, &self.iface)?;
            enc_bool(&mut e, 2, self.enabled)?;
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.iface = Some(read_text(&mut d)?),
                2 => out.enabled = Some(read_bool(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct NetPowerSaveResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

impl TaggedCbor for NetPowerSaveResponse {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            enc_str(&mut e, 1, &self.iface)?;
            enc_bool(&mut e, 2, self.enabled)?;
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.iface = Some(read_text(&mut d)?),
                2 => out.enabled = Some(read_bool(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct NetConfigureIpRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_local_v6: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_ipv4: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_v4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_v6: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp: Option<bool>,
}

impl TaggedCbor for NetConfigureIpRequest {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            enc_str(&mut e, 1, &self.iface)?;
            enc_str(&mut e, 2, &self.link_local_v6)?;
            enc_str(&mut e, 3, &self.ipv4)?;
            enc_bool(&mut e, 4, self.auto_ipv4)?;
            enc_str(&mut e, 5, &self.gateway_v4)?;
            enc_str(&mut e, 6, &self.ipv6)?;
            enc_str(&mut e, 7, &self.gateway_v6)?;
            enc_bool(&mut e, 8, self.dhcp)?;
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.iface = Some(read_text(&mut d)?),
                2 => out.link_local_v6 = Some(read_text(&mut d)?),
                3 => out.ipv4 = Some(read_text(&mut d)?),
                4 => out.auto_ipv4 = Some(read_bool(&mut d)?),
                5 => out.gateway_v4 = Some(read_text(&mut d)?),
                6 => out.ipv6 = Some(read_text(&mut d)?),
                7 => out.gateway_v6 = Some(read_text(&mut d)?),
                8 => out.dhcp = Some(read_bool(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct NetConfigureIpResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_local_v6: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_v4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp_started: Option<bool>,
}

impl TaggedCbor for NetConfigureIpResponse {
    fn encode_cbor(&self) -> Vec<u8> {
        encode_with_growth(|out| {
            let mut e = Encoder::from_slice(out);
            e.begin_tagged().ok()?;
            enc_str(&mut e, 1, &self.iface)?;
            enc_str(&mut e, 2, &self.link_local_v6)?;
            enc_str(&mut e, 3, &self.ipv4)?;
            enc_str(&mut e, 4, &self.gateway_v4)?;
            enc_bool(&mut e, 5, self.dhcp_started)?;
            e.end().ok()?;
            Some(e.len())
        })
    }

    fn decode_cbor(input: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(input);
        d.begin_tagged_or_map().map_err(|_| "not a CBOR map")?;
        let mut out = Self::default();
        while !d.at_container_end() {
            match d.uint().map_err(|_| "invalid field tag")? {
                1 => out.iface = Some(read_text(&mut d)?),
                2 => out.link_local_v6 = Some(read_text(&mut d)?),
                3 => out.ipv4 = Some(read_text(&mut d)?),
                4 => out.gateway_v4 = Some(read_text(&mut d)?),
                5 => out.dhcp_started = Some(read_bool(&mut d)?),
                _ => d.skip().map_err(|_| "invalid value")?,
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod net_tests {
    use super::*;

    #[test]
    fn net_structs_round_trip_tagged_cbor() {
        let check = NetBssidCheckResponse {
            ssid: Some("costin".into()),
            current_bssid: Some("50:d4:f7:fe:75:59".into()),
            current_rssi_dbm: Some(-77),
            best_bssid: Some("60:e3:27:fb:80:47".into()),
            best_rssi_dbm: Some(-56),
            best_freq_mhz: Some(5220),
            candidate_count: Some(2),
            should_switch: Some(true),
            switched: Some(false),
            reason: Some("roam_recommended".into()),
            candidates: Some(vec![
                BssidCandidate {
                    bssid: Some("60:e3:27:fb:80:47".into()),
                    ssid: Some("costin".into()),
                    freq_mhz: Some(5220),
                    channel: Some(44),
                    rssi_dbm: Some(-56),
                    seen_ms_ago: Some(120),
                    current: Some(false),
                },
                BssidCandidate {
                    bssid: Some("50:d4:f7:fe:75:59".into()),
                    ssid: Some("costin".into()),
                    freq_mhz: Some(5220),
                    channel: Some(44),
                    rssi_dbm: Some(-77),
                    seen_ms_ago: Some(120),
                    current: Some(true),
                },
            ]),
        };
        let encoded = check.encode_cbor();
        let decoded = NetBssidCheckResponse::decode_cbor(&encoded).unwrap();
        assert_eq!(decoded, check);

        let status = NetStatusResponse {
            iface: Some("wlan0".into()),
            state: Some("sta".into()),
            ssid: Some("costin".into()),
            bssid: Some("60:e3:27:fb:80:47".into()),
            freq_mhz: Some(5220),
            channel: Some(44),
            rssi_dbm: Some(-56),
            power_save: Some(false),
            link_local_v6: Some("fe80::4".into()),
            ipv4: Some("192.168.0.4/22".into()),
            gateway_v4: Some("192.168.1.254".into()),
            hostname: Some("host4".into()),
            host_index: Some(4),
            fallback_active: Some(false),
            roam_enabled: Some(true),
            last_roam_reason: Some("already_best".into()),
            ap_iface: Some("p2p-wlan0-0".into()),
        };
        assert_eq!(
            NetStatusResponse::decode_cbor(&status.encode_cbor()).unwrap(),
            status
        );

        let cfg = NetConfigureIpRequest {
            iface: Some("wlan0".into()),
            link_local_v6: Some("device_id".into()),
            ipv4: Some("192.168.0.17/22".into()),
            auto_ipv4: Some(true),
            gateway_v4: Some("192.168.1.254".into()),
            ipv6: None,
            gateway_v6: None,
            dhcp: Some(false),
        };
        assert_eq!(
            NetConfigureIpRequest::decode_cbor(&cfg.encode_cbor()).unwrap(),
            cfg
        );
    }
}
