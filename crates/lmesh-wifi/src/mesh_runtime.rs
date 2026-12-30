use std::{
    path::PathBuf,
    sync::{Arc, LazyLock},
    time::Instant,
};

use crate::mesh_core::{LmeshService, LocalDiscovery};
use crate::rpc_router::{
    AcceptedStream, Authorized, Call, CallContext, Handler, LocalOnly, Method, MethodStreamHandler,
    OpenStreamFuture, Registry, RegistryStreamHandler, Reply, StreamHandler, StreamOutcome,
    StreamPeerMode, TypedHandler, methods,
};
use anyhow::{Context, Result};
use tokio::time::{Duration, sleep};
use tracing::{debug, error, warn};

/// Keep host multicast presence aligned with NAN/NOW/ESP refreshes. Operators
/// may still override this through `LMESH_ANNOUNCE_INTERVAL_SECS`.
const DEFAULT_ANNOUNCE_INTERVAL_SECS: u64 = 5 * 60;
const ANNOUNCE_INTERVAL_ENV: &str = "LMESH_ANNOUNCE_INTERVAL_SECS";
const RAW_WIFI_CHANNEL_ENV: &str = "LMESH_RAW_WIFI_CHANNEL";
const MUX_UDS_ENV: &str = "LMESH_MUX_UDS";
const AUTH_FILE_ENV: &str = "LMESH_AUTH_FILE";

/// Load `lmesh`'s peer authorization config from `LMESH_AUTH_FILE`,
/// `$HOME/etc/auth.toml`, or `AuthConfig::load_for_app("lmesh")`.
pub fn load_lmesh_auth_config() -> Arc<mesh::auth::AuthConfig> {
    if let Ok(path) = std::env::var(AUTH_FILE_ENV) {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            let p = std::path::Path::new(trimmed);
            match mesh::auth::AuthConfig::load(p) {
                Ok(config) => return Arc::new(config),
                Err(error) => {
                    warn!(path = %p.display(), %error, "lmesh_auth_file_load_failed");
                }
            }
        }
    }
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        let p = PathBuf::from(home).join("etc").join("auth.toml");
        if p.exists() {
            match mesh::auth::AuthConfig::load(&p) {
                Ok(config) => return Arc::new(config),
                Err(error) => {
                    warn!(path = %p.display(), %error, "lmesh_auth_home_load_failed");
                }
            }
        }
    }
    Arc::new(mesh::auth::AuthConfig::load_for_app("lmesh").unwrap_or_default())
}

/// Process-local endpoints for a Linux mesh service.
///
/// These are code defaults, deliberately selected by each binary rather than
/// injected through environment variables.  Deployment configuration may still
/// control radio interfaces and credentials, but not the identity of the
/// control/admin endpoints.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuntimeDefaults {
    pub control_socket: &'static str,
    /// Local `quic-mux` Unix stream socket (`""` disables it unless `LMESH_MUX_UDS` overrides).
    pub mux_socket: &'static str,
    pub http_port: u16,
    /// Normal unicast object/QUIC-lite listener: the one DMesh UDP port every platform
    /// (ESP32, Android, Linux) serves, so a peer needs no per-platform port. A client such
    /// as `dmesh-cli` binds an ephemeral port instead of this one.
    pub udp_port: u16,
}

/// Stable endpoints for the Linux mesh daemon.
pub const LMESH_DEFAULTS: RuntimeDefaults = RuntimeDefaults {
    control_socket: "/run/mesh/lmesh/mesh.sock.fval",
    mux_socket: "/run/mesh/lmesh/mesh.mux.sock",
    http_port: 18981,
    udp_port: 3339,
};

static COMMON_REGISTRY: LazyLock<mesh::registry::ServiceRegistry> =
    LazyLock::new(|| mesh::registry::ServiceRegistry::new("lmesh"));

/// Registers an executable's own handlers (for example a bearer it owns) with
/// the service registry. It receives this node's compressed P-256 public key,
/// the default control-plane root a pairing installs.
pub type RegistryExtension =
    Box<dyn FnOnce(&Registry, &[u8], &Arc<LocalDiscovery>) + Send>;

/// Who owns the Wi-Fi radio. `Internal` is this crate's `RadioService` (the
/// experimental AP/NAN/NOW stack). `External` means the executable runs the radio
/// itself (`rawnan`'s raw bearer) and registers every radio-facing method; this crate
/// then neither starts the radio nor registers those methods.
pub enum RadioOwner {
    Internal(Arc<dyn crate::espnow_bearer::EspNowIngress>),
    External,
}

/// Run the shared Linux mesh control plane.
pub async fn run_mesh_service(
    defaults: RuntimeDefaults,
    now_mux: Option<quic_mux::TokioMux>,
    now_peer: Option<Arc<std::sync::atomic::AtomicU64>>,
    mux_acceptors: Vec<quic_mux::TokioMuxAcceptor>,
    radio: RadioOwner,
    extend: RegistryExtension,
) -> Result<()> {
    let (trace_buffer, _trace_guard) = mesh::local_trace::init("lmesh");
    mesh::local_trace::serve("lmesh", trace_buffer.clone());
    if let Err(error) = run_server(defaults, now_mux, now_peer, mux_acceptors, radio, extend).await
    {
        // mesh-init intentionally discards child stderr in the production
        // service unit. Persist the startup failure in the service log so a
        // stale control socket is diagnosable without changing radio state or
        // replacing the supervised process by hand.
        error!(error = %error, "lmesh_server_terminated");
        return Err(error);
    }
    Ok(())
}

async fn run_server(
    defaults: RuntimeDefaults,
    now_mux: Option<quic_mux::TokioMux>,
    now_peer: Option<Arc<std::sync::atomic::AtomicU64>>,
    mux_acceptors: Vec<quic_mux::TokioMuxAcceptor>,
    radio: RadioOwner,
    extend: RegistryExtension,
) -> Result<()> {
    crate::mesh_core::note_service_started();
    let external_radio = matches!(radio, RadioOwner::External);
    let mut discovery = LocalDiscovery::new(None).await?;
    // The shared LAN label is local configuration only. The wire announce
    // carries the resulting IPv6 address and this service's distinct UDP
    // port; a receiver records the ingress interface/scope itself.
    discovery.configure_announce_udp6("costin", defaults.udp_port);
    // Multicast discovery is intentionally the separate shared 5227 socket.
    // Normal QUIC and directed-check traffic starts below on the service port.
    discovery.start().await?;
    let discovery = Arc::new(discovery);
    let service = Arc::new(LmeshService::new(discovery.clone()));
    if let Some(mux) = now_mux {
        service.set_now_mux(mux);
    }
    if let Some(peer) = now_peer {
        service.set_now_peer(peer);
    }
    if let RadioOwner::Internal(ingress) = radio {
        service.set_espnow_ingress(ingress);
    }
    // Netlink is only an advisory hint. A base-device event waits for the USB
    // driver to settle, then runs the same presence-edge check as the periodic
    // fallback. AP, monitor, carrier, and P2P events are ignored.
    let owned_interfaces = service.wifi_owned_interfaces();
    let owned_base_interfaces = owned_interfaces.names().to_vec();
    let owns_wifi = !owned_base_interfaces.is_empty() && !external_radio;
    if owns_wifi {
        let (link_events, mut link_event_rx) = tokio::sync::mpsc::unbounded_channel();
        std::thread::spawn(move || {
            lmesh_wifi::recovery::watch_link_events(owned_interfaces, link_events)
        });
        let recovery_service = service.clone();
        tokio::spawn(async move {
            while let Some(event) = link_event_rx.recv().await {
                let is_base = event
                    .iface
                    .as_deref()
                    .is_some_and(|iface| owned_base_interfaces.iter().any(|owned| owned == iface));
                if !is_base {
                    continue;
                }
                sleep(Duration::from_secs(30)).await;
                let result = recovery_service.reconcile_wifi_health();
                if result.get("state").and_then(serde_json::Value::as_str)
                    == Some("reappeared_reinitialized")
                {
                    warn!(?event, ?result, "lmesh_wifi_reappeared_reinitialized");
                }
            }
        });
        let presence_service = service.clone();
        tokio::spawn(async move {
            // Establish the initial presence state without disturbing an already
            // initialized radio, then provide a five-minute fallback for missed
            // USB/netlink events.
            let _ = presence_service.reconcile_wifi_health();
            loop {
                sleep(Duration::from_secs(5 * 60)).await;
                let result = presence_service.reconcile_wifi_health();
                if result.get("state").and_then(serde_json::Value::as_str)
                    == Some("reappeared_reinitialized")
                {
                    warn!(?result, "lmesh_wifi_periodic_reappeared_reinitialized");
                }
            }
        });
    }
    // One registry serves both the QUIC streams and the control socket.
    let public_key = discovery.public_key_bytes().to_vec();
    let extension_discovery = discovery.clone();
    let cbor_handler = LmeshCborHandler::new(service.clone(), external_radio, move |registry| {
        extend(registry, &public_key, &extension_discovery)
    });
    // QUIC streams route passive `ComponentDirectory` components first (single-pass
    // envelope decode + lazy activation) and fall back to `RegistryStreamHandler`
    // for legacy numeric methods. A text-named common ssh-mesh method is numbered
    // at the edge before fallback dispatch.
    let auth = load_lmesh_auth_config();
    let current_uid = unsafe { libc::getuid() };
    let udp_fallback = Arc::new(
        RegistryStreamHandler::new(cbor_handler.registry.clone())
            .with_header_rewrite(number_common_names_in_header),
    );
    let udp_net_fallback = udp_fallback.clone();
    let mux_local_fallback = Arc::new(
        RegistryStreamHandler::new(cbor_handler.registry.clone())
            .with_header_rewrite(number_common_names_in_header),
    );
    let udp_handler = Arc::new(LmeshNodeStreamHandler {
        components: cbor_handler.components.clone(),
        fallback: udp_fallback,
    });
    for mut acceptor in mux_acceptors {
        let udp_handler = udp_handler.clone();
        tokio::task::spawn_local(async move {
            while let Some(mut stream) = acceptor.accept().await {
                if let Err(error) = udp_handler.accept(&mut stream).await {
                    warn!(%error, "lmesh_quic_stream_failed");
                }
            }
        });
    }
    if defaults.udp_port != 0 {
        let udp_link = bind_udp_quic_listener(defaults.udp_port).await?;
        let local_addr = udp_link
            .local_addr()
            .unwrap_or_else(|_| std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, defaults.udp_port)));
        tokio::spawn(serve_udp_quic_listener(
            udp_link,
            cbor_handler.components.clone(),
            udp_net_fallback,
        ));
        debug!(addr = %local_addr, "lmesh_quic_udp_started");
    }
    debug!(port = defaults.udp_port, "lmesh_quic_node_started");
    if let Some(mux_uds_path) = resolve_mux_uds_path(defaults)? {
        let uds_listener = bind_mux_uds_listener(&mux_uds_path).await?;
        tokio::spawn(serve_component_mux_uds_listener(
            uds_listener,
            cbor_handler.components.clone(),
            mux_local_fallback,
            auth.clone(),
        ));
        debug!(path = %mux_uds_path.display(), "lmesh_mux_uds_started");
    }
    // The validated multicast observation updates this daemon's radio inventory.
    let announce_service = service.clone();
    discovery
        .set_announce_observer(Arc::new(move |peer, announce, packet| {
            announce_service.observe_multicast_announce(peer, announce, packet);
        }))
        .await;
    discovery.announce().await?;
    let active_publish_started = Instant::now();
    if owns_wifi {
        match service.refresh_active_nan_publish(0) {
            Ok(status) => debug!(?status, "rawnan_active_publish_configured"),
            Err(error) => warn!(%error, "rawnan_active_publish_configure_failed"),
        }
        let channel = raw_wifi_channel();
        // A Wi-Fi-owning lmesh launcher may opt into its local P2P/NAN fixture.
        let p2p_started = service.start_default_p2p_go(channel);
        if p2p_started.get("ok").and_then(serde_json::Value::as_bool) == Some(true) {
            debug!(?p2p_started, channel, "lmesh_default_p2p_nan_started");
        } else {
            warn!(?p2p_started, channel, "lmesh_default_p2p_nan_start_failed");
        }
    } else {
        debug!("lmesh_udp_only_no_wifi_owner");
    }
    debug!(
        public_key = %service.public_key_b64(),
        "service_started"
    );

    let discovery_periodic = discovery.clone();
    let announce_interval = announce_interval();
    tokio::spawn(async move {
        loop {
            sleep(announce_interval).await;
            if let Err(e) = discovery_periodic.announce().await {
                warn!("Failed to send announcement: {}", e);
            }
        }
    });
    // Keep NAN publish aligned with UDP multicast. Updating the descriptor
    // makes it pending for the next DW; it does not send from this timer or
    // change the permanent monitor fixture.
    if owns_wifi {
        let active_publish_service = service.clone();
        tokio::spawn(async move {
            loop {
                sleep(Duration::from_secs(DEFAULT_ANNOUNCE_INTERVAL_SECS)).await;
                let uptime_secs = active_publish_started.elapsed().as_secs();
                if let Err(error) = active_publish_service.refresh_active_nan_publish(uptime_secs) {
                    warn!(%error, "rawnan_active_publish_refresh_failed");
                }
            }
        });
    }

    let listen_path = standalone_listen_path(defaults)?;
    let listen_path = listen_path.to_string_lossy().into_owned();
    let cbor_path = listen_path;
    if std::path::Path::new(&cbor_path).exists() {
        anyhow::ensure!(
            mesh::seqpacket::UnixSeqpacket::connect(&cbor_path)
                .await
                .is_err(),
            "lmesh control socket {cbor_path} is already active"
        );
    }
    if let Err(error) = std::fs::remove_file(&cbor_path)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        return Err(error).with_context(|| format!("remove stale {cbor_path}"));
    }
    let listener = mesh::seqpacket::UnixSeqpacketListener::bind(&cbor_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cbor_path, std::fs::Permissions::from_mode(0o666))?;
    }
    // lmesh is the local control-plane endpoint. Once its UDS listener is
    // ready, actively ask every enabled bearer for current peer presence.
    // This complements (rather than replaces) the boot/periodic multicast
    // announcement above: it prompts NAN/NOW peers to publish immediately
    // and sends the matching UDP6 multicast announce.
    // Run it outside the accept loop so a slow or unavailable optional radio
    // never delays control-socket readiness.
    let boot_registry = cbor_handler.registry.clone();
    tokio::spawn(async move {
        sleep(Duration::from_secs(1)).await;
        if dispatch_local_discovery_active(&boot_registry).await {
            debug!("lmesh_boot_discovery_submitted");
        } else {
            warn!("lmesh_boot_discovery_failed");
        }
    });
    loop {
        let stream = listener.accept().await.context("lmesh CBOR accept")?;
        let (peer_uid, _peer_gid) = match stream.peer_cred() {
            Ok(cred) => cred,
            Err(error) => {
                warn!(%error, "lmesh_cbor_peer_cred_failed");
                continue;
            }
        };
        if !auth.is_uid_authorized(peer_uid, current_uid) && auth.get_delegate(peer_uid).is_none() {
            warn!(peer_uid, current_uid, "lmesh_cbor_peer_rejected");
            continue;
        }
        let handler = cbor_handler.clone();
        let auth = auth.clone();
        tokio::spawn(async move {
            if let Err(error) =
                handle_seqpacket_connection(stream, handler, peer_uid, current_uid, auth).await
            {
                error!(%error, "lmesh_cbor_connection_error");
            }
        });
    }
}

fn announce_interval() -> Duration {
    let secs = std::env::var(ANNOUNCE_INTERVAL_ENV)
        .ok()
        .and_then(|value| parse_announce_interval_secs(&value));
    Duration::from_secs(secs.unwrap_or(DEFAULT_ANNOUNCE_INTERVAL_SECS))
}

fn raw_wifi_channel() -> u8 {
    std::env::var(RAW_WIFI_CHANNEL_ENV)
        .ok()
        .and_then(|value| value.parse::<u8>().ok())
        .filter(|channel| (1..=13).contains(channel))
        .unwrap_or(6)
}

fn parse_announce_interval_secs(value: &str) -> Option<u64> {
    let secs = value.trim().parse::<u64>().ok()?;
    (secs > 0).then_some(secs)
}

fn standalone_listen_path(defaults: RuntimeDefaults) -> Result<PathBuf> {
    resolve_relative_path(PathBuf::from(defaults.control_socket))
}

fn is_disabled_endpoint_value(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.is_empty()
        || trimmed == "0"
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed.eq_ignore_ascii_case("off")
}

fn resolve_mux_uds_path(defaults: RuntimeDefaults) -> Result<Option<PathBuf>> {
    let raw = std::env::var(MUX_UDS_ENV).unwrap_or_else(|_| defaults.mux_socket.to_owned());
    let trimmed = raw.trim();
    if is_disabled_endpoint_value(trimmed) {
        return Ok(None);
    }
    Ok(Some(resolve_relative_path(PathBuf::from(trimmed))?))
}

/// Bind a UDP listener for QUIC datagram links, falling back to `0.0.0.0` if `[::]` is unavailable.
pub async fn bind_udp_quic_listener(port: u16) -> Result<quic_link::TokioUdpLink> {
    let v6 = std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port));
    match quic_link::TokioUdpLink::bind(v6).await {
        Ok(link) => Ok(link),
        Err(err) => {
            let v4 = std::net::SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, port));
            quic_link::TokioUdpLink::bind(v4)
                .await
                .with_context(|| format!("bind lmesh UDP QUIC listener on {v6} ({err}) and {v4}"))
        }
    }
}

const MAX_UDP_PEER_SESSIONS: usize = 64;
const UDP_PEER_CHANNEL_CAPACITY: usize = 64;
const UDP_REINJECT_MIN_QUIET_MS: u64 = 20;

struct UdpPeerSession {
    inbound_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    active_streams: Arc<std::sync::atomic::AtomicUsize>,
    handled_streams: Arc<std::sync::atomic::AtomicU64>,
    last_finished_ms: Arc<std::sync::atomic::AtomicU64>,
    last_activity_ms: u64,
    first_pkt: Vec<u8>,
    started: Instant,
    mux: quic_mux::TokioMux,
    driver_task: tokio::task::JoinHandle<()>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl UdpPeerSession {
    fn shutdown(self) {
        self.mux.close();
        self.driver_task.abort();
        self.accept_task.abort();
    }

    fn should_reset_on_packet(&self, data: &[u8]) -> bool {
        use std::sync::atomic::Ordering;
        if self.driver_task.is_finished() || self.accept_task.is_finished() {
            return true;
        }
        if self.active_streams.load(Ordering::Acquire) > 0
            || self.handled_streams.load(Ordering::Acquire) == 0
        {
            return false;
        }
        let Ok((hdr, hdr_len)) = quic_link::ShortHeader::decode_with_expected(data, 1) else {
            return false;
        };
        if hdr.packet_number != 1 || hdr_len >= data.len() {
            return false;
        }
        if self.first_pkt.as_slice() != data {
            return true;
        }
        let last_done = self.last_finished_ms.load(Ordering::Acquire);
        let now_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        now_ms.saturating_sub(last_done) >= UDP_REINJECT_MIN_QUIET_MS
    }
}

fn spawn_udp_peer_session(
    udp_link: quic_link::TokioUdpLink,
    peer: std::net::SocketAddr,
    first_pkt: Vec<u8>,
    components: Arc<mesh::ComponentDirectory>,
    fallback: Arc<RegistryStreamHandler>,
    created_at_ms: u64,
) -> UdpPeerSession {
    use quic_base::{
        AssociationEgress, DEFAULT_HEADROOM, DEFAULT_MAX_PAYLOAD, PacketPool, PoolPacket,
        StreamPriority, TxPacketMeta, LazyPacket, LazyPool,
    };
    use quic_link::{
        AssocConfig, CongestionMode, ConnectionId, LinkId, LinkProfile, LinkTxOutcome,
        PacingConfig, QuicLinkAssoc,
    };
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    let (mux, mut acceptor) = quic_mux::TokioMux::spawn(false, quic_mux::TokioMuxConfig::default());
    let (mux_to_link_tx, mut mux_to_link_rx) =
        tokio::sync::mpsc::channel::<Vec<u8>>(UDP_PEER_CHANNEL_CAPACITY);
    let (link_to_mux_tx, link_to_mux_rx) =
        tokio::sync::mpsc::channel::<Vec<u8>>(UDP_PEER_CHANNEL_CAPACITY);
    let (inbound_tx, mut inbound_rx) =
        tokio::sync::mpsc::channel::<Vec<u8>>(UDP_PEER_CHANNEL_CAPACITY);

    let mux_mtu = DEFAULT_MAX_PAYLOAD.saturating_sub(QuicLinkAssoc::<LazyPacket>::MAX_OUTER_HEADER_OVERHEAD);
    mux.add_packet_link(mux_to_link_tx, link_to_mux_rx, mux_mtu, 10);

    let active_streams = Arc::new(AtomicUsize::new(0));
    let handled_streams = Arc::new(AtomicU64::new(0));
    let last_finished_ms = Arc::new(AtomicU64::new(0));
    let session_started = Instant::now();

    let driver_task = tokio::spawn(async move {
        let pool = LazyPool::with_default_geometry(256);
        let cid = ConnectionId::new(1).expect("non-zero CID");
        let assoc_config = AssocConfig {
            local_cid: None,
            default_peer_cid: cid,
            ..AssocConfig::default()
        };
        let mut assoc = QuicLinkAssoc::<LazyPacket>::new(assoc_config);
        let link_id = LinkId(1);
        let mut profile = LinkProfile::udp_datagram(1, DEFAULT_MAX_PAYLOAD, cid);
        if let CongestionMode::NewRenoPaced {
            initial_window_bytes,
            ..
        } = profile.congestion_mode
        {
            profile.congestion_mode = CongestionMode::NewRenoPaced {
                initial_window_bytes: initial_window_bytes.max(64 * 1024),
                pacing: PacingConfig::disabled(profile.mtu),
            };
        }
        assoc.upsert_link(link_id, profile);
        let mut pending_mux_frames: VecDeque<Vec<u8>> = VecDeque::new();

        loop {
            let now_us = u64::try_from(session_started.elapsed().as_micros()).unwrap_or(u64::MAX);
            assoc.set_now_us(now_us);

            while let Some(raw) = pending_mux_frames.pop_front() {
                let Ok(mut pkt) = pool.alloc() else {
                    pending_mux_frames.push_front(raw);
                    break;
                };
                if pkt.append(&raw).is_err() {
                    continue;
                }
                let meta = TxPacketMeta {
                    association: assoc.config().assoc_id,
                    stream_id: None,
                    priority: StreamPriority::NORMAL,
                    retransmittable: true,
                };
                if assoc.send_packet(meta, pkt).is_err() {
                    pending_mux_frames.push_front(raw);
                    break;
                }
            }

            let mut pool_clone = pool.clone();
            assoc.poll_timers(&mut pool_clone, now_us);

            while let Some(out) = assoc.pop_outbound_packet() {
                let outcome = loop {
                    match udp_link.try_send_packet(&out.packet, peer) {
                        Ok(o) => break o,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            if udp_link.socket().writable().await.is_err() {
                                break LinkTxOutcome::Failed;
                            }
                        }
                        Err(_) => break LinkTxOutcome::Failed,
                    }
                };
                let done_us =
                    u64::try_from(session_started.elapsed().as_micros()).unwrap_or(u64::MAX);
                assoc.on_driver_complete(out.link_id, out.packet_number, outcome, done_us);
            }

            let now_us = u64::try_from(session_started.elapsed().as_micros()).unwrap_or(u64::MAX);
            let sleep_dur = match assoc.next_deadline_us() {
                Some(dl) => Duration::from_micros(dl.saturating_sub(now_us).max(500)),
                None if !pending_mux_frames.is_empty() => Duration::from_millis(2),
                None => Duration::from_millis(25),
            };

            tokio::select! {
                biased;
                maybe_in = inbound_rx.recv() => {
                    let Some(raw_in) = maybe_in else {
                        break;
                    };
                    if let Ok(mut pkt) = pool.alloc_with_headroom(DEFAULT_HEADROOM) {
                        if pkt.append(&raw_in).is_ok() {
                            let rx_us = u64::try_from(session_started.elapsed().as_micros())
                                .unwrap_or(u64::MAX);
                            if let Ok(outcome) = assoc.receive_packet(link_id, pkt, rx_us)
                                && let Some(mux_pkt) = outcome.mux_packet
                            {
                                let bytes = mux_pkt.bytes().to_vec();
                                drop(mux_pkt);
                                if link_to_mux_tx.send(bytes).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
                maybe_raw = mux_to_link_rx.recv(),
                    if pending_mux_frames.len() < UDP_PEER_CHANNEL_CAPACITY =>
                {
                    match maybe_raw {
                        Some(raw) => {
                            pending_mux_frames.push_back(raw);
                            while pending_mux_frames.len() < UDP_PEER_CHANNEL_CAPACITY {
                                match mux_to_link_rx.try_recv() {
                                    Ok(next) => pending_mux_frames.push_back(next),
                                    Err(_) => break,
                                }
                            }
                        }
                        None => {
                            if pending_mux_frames.is_empty() {
                                break;
                            }
                        }
                    }
                }
                _ = sleep(sleep_dur) => {}
            }
        }
    });

    let active_clone = active_streams.clone();
    let handled_clone = handled_streams.clone();
    let finished_clone = last_finished_ms.clone();
    let accept_task = tokio::spawn(async move {
        while let Some(mux_stream) = acceptor.accept().await {
            let c = components.clone();
            let f = fallback.clone();
            let active = active_clone.clone();
            let handled = handled_clone.clone();
            let finished = finished_clone.clone();
            active.fetch_add(1, Ordering::AcqRel);
            tokio::spawn(async move {
                if let Err(error) = serve_component_mux_stream(mux_stream, &c, &f).await {
                    warn!(%error, %peer, "lmesh_udp_stream_failed");
                }
                finished.store(
                    u64::try_from(session_started.elapsed().as_millis())
                        .unwrap_or(u64::MAX)
                        .max(1),
                    Ordering::Release,
                );
                handled.fetch_add(1, Ordering::AcqRel);
                active.fetch_sub(1, Ordering::AcqRel);
            });
        }
    });

    UdpPeerSession {
        inbound_tx,
        active_streams,
        handled_streams,
        last_finished_ms,
        last_activity_ms: created_at_ms,
        first_pkt,
        started: session_started,
        mux,
        driver_task,
        accept_task,
    }
}

/// Serve incoming UDP QUIC datagrams by demultiplexing each peer address onto a session.
pub async fn serve_udp_quic_listener(
    udp_link: quic_link::TokioUdpLink,
    components: Arc<mesh::ComponentDirectory>,
    fallback: Arc<RegistryStreamHandler>,
) {
    let mut buf = vec![0u8; quic_base::DEFAULT_MAX_PAYLOAD + 64];
    let mut peers: std::collections::HashMap<std::net::SocketAddr, UdpPeerSession> =
        std::collections::HashMap::new();
    let started = Instant::now();

    loop {
        let (len, from) = match udp_link.socket().recv_from(&mut buf).await {
            Ok(pair) => pair,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(err) => {
                warn!(error = %err, "lmesh_udp_recv_failed");
                sleep(Duration::from_millis(20)).await;
                continue;
            }
        };
        if len == 0 {
            continue;
        }
        let now_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let data = &buf[..len];

        let need_new = peers
            .get(&from)
            .is_some_and(|session| session.should_reset_on_packet(data));
        if need_new && let Some(old) = peers.remove(&from) {
            old.shutdown();
        }
        if !peers.contains_key(&from) {
            if peers.len() >= MAX_UDP_PEER_SESSIONS {
                let expired = peers
                    .iter()
                    .find(|(_, s)| s.driver_task.is_finished() || s.accept_task.is_finished())
                    .map(|(&addr, _)| addr)
                    .or_else(|| {
                        peers
                            .iter()
                            .min_by_key(|(_, s)| s.last_activity_ms)
                            .map(|(&addr, _)| addr)
                    });
                if let Some(evict_addr) = expired
                    && let Some(old) = peers.remove(&evict_addr)
                {
                    old.shutdown();
                }
            }
            let session = spawn_udp_peer_session(
                udp_link.clone(),
                from,
                data.to_vec(),
                components.clone(),
                fallback.clone(),
                now_ms,
            );
            peers.insert(from, session);
        }
        if let Some(session) = peers.get_mut(&from) {
            session.last_activity_ms = now_ms;
            let _ = session.inbound_tx.try_send(data.to_vec());
        }
    }
}

/// Bind a local Unix stream listener for `quic-mux`, refusing to clobber an active daemon socket.
pub async fn bind_mux_uds_listener(path: &std::path::Path) -> Result<tokio::net::UnixListener> {
    if path.exists() {
        anyhow::ensure!(
            tokio::net::UnixStream::connect(path).await.is_err(),
            "lmesh mux socket {} is already active",
            path.display()
        );
    }
    if let Err(error) = std::fs::remove_file(path)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        return Err(error).with_context(|| format!("remove stale {}", path.display()));
    }
    let listener = tokio::net::UnixListener::bind(path)
        .with_context(|| format!("bind lmesh mux socket {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    }
    Ok(listener)
}

/// Serve one `quic-mux` byte-stream bearer (`TcpStream` or `UnixStream`), dispatching every
/// peer-opened [`quic_mux::MuxStream`] through `handler`.
pub async fn serve_mux_stream_connection<S>(
    stream: S,
    handler: Arc<RegistryStreamHandler>,
    config: quic_mux::TokioMuxConfig,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
{
    let (mux, mut acceptor) = quic_mux::TokioMux::server(stream, config);
    while let Some(mut mux_stream) = acceptor.accept().await {
        let h = handler.clone();
        tokio::spawn(async move {
            if let Err(error) = h.serve(&mut mux_stream).await {
                warn!(%error, "lmesh_mux_stream_failed");
            }
        });
    }
    drop(mux);
}

/// Alias for [`serve_mux_stream_connection`] dispatching peer-opened [`quic_mux::MuxStream`]s
/// on a `quic-mux` connection through `handler`.
pub async fn serve_mux_connection<S>(
    stream: S,
    handler: Arc<RegistryStreamHandler>,
    config: quic_mux::TokioMuxConfig,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
{
    serve_mux_stream_connection(stream, handler, config).await;
}

/// Accept local `quic-mux` connections on `listener` and dispatch peer streams through `handler`.
pub async fn serve_mux_uds_listener(
    listener: tokio::net::UnixListener,
    handler: Arc<RegistryStreamHandler>,
) {
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let h = handler.clone();
                tokio::spawn(async move {
                    serve_mux_stream_connection(stream, h, quic_mux::TokioMuxConfig::default())
                        .await;
                });
            }
            Err(error) => {
                warn!(%error, "lmesh_mux_uds_accept_failed");
                sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

/// Serve one `MeshStream` (`quic_mux::MuxStream`, TCP, or UDS): decode the opening envelope
/// in a single pass, route passively registered components through [`mesh::ComponentDirectory`]
/// (activating on demand), and rewind into `fallback` for legacy numeric methods.
pub async fn serve_component_mux_stream<S>(
    mut stream: S,
    components: &mesh::ComponentDirectory,
    fallback: &RegistryStreamHandler,
) -> Result<()>
where
    S: mesh::MeshStream + 'static,
{
    let (envelope, framed) = match mesh::read_envelope_prefix(&mut stream).await {
        Ok(parts) => parts,
        Err(error) => {
            if error.kind() == std::io::ErrorKind::InvalidData {
                let _ = tokio::io::AsyncWriteExt::write_all(
                    &mut stream,
                    &frpc::envelope::encode_error_header(
                        None,
                        b"invalid stream envelope header",
                    ),
                )
                .await;
                let _ = tokio::io::AsyncWriteExt::shutdown(&mut stream).await;
            }
            return Err(error.into());
        }
    };
    let is_component = envelope
        .component()
        .is_some_and(|comp| components.has_component(comp));
    if is_component {
        let (_, remaining) = framed.into_parts();
        let boxed: Box<dyn mesh::MeshStream> = Box::new(stream);
        let framed_owned = mesh::FramedStream::new(boxed, remaining);
        return components.serve_framed_stream(envelope, framed_owned).await;
    }
    let mut rewound = mesh::rewind_envelope(envelope, framed);
    fallback.serve(&mut rewound).await.map_err(Into::into)
}

/// Serve one `quic-mux` connection, routing peer streams through `components` first and
/// falling back to `fallback` for legacy numeric methods.
pub async fn serve_component_mux_connection<S>(
    stream: S,
    components: Arc<mesh::ComponentDirectory>,
    fallback: Arc<RegistryStreamHandler>,
    config: quic_mux::TokioMuxConfig,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
{
    let (mux, mut acceptor) = quic_mux::TokioMux::server(stream, config);
    while let Some(mux_stream) = acceptor.accept().await {
        let c = components.clone();
        let f = fallback.clone();
        tokio::spawn(async move {
            if let Err(error) = serve_component_mux_stream(mux_stream, &c, &f).await {
                warn!(%error, "lmesh_mux_stream_failed");
            }
        });
    }
    drop(mux);
}

/// Accept local `quic-mux` UDS connections and route streams through `components` then `fallback`,
/// enforcing `SO_PEERCRED` and `auth` delegation rules per connection.
pub async fn serve_component_mux_uds_listener(
    listener: tokio::net::UnixListener,
    components: Arc<mesh::ComponentDirectory>,
    fallback: Arc<RegistryStreamHandler>,
    auth: Arc<mesh::auth::AuthConfig>,
) {
    let current_uid = unsafe { libc::getuid() };
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let peer_uid = match stream.peer_cred() {
                    Ok(cred) => cred.uid(),
                    Err(error) => {
                        warn!(%error, "lmesh_mux_uds_peer_cred_failed");
                        continue;
                    }
                };
                if !auth.is_uid_authorized(peer_uid, current_uid)
                    && auth.get_delegate(peer_uid).is_none()
                {
                    warn!(peer_uid, current_uid, "lmesh_mux_uds_peer_rejected");
                    continue;
                }
                let conn_fallback = Arc::new((*fallback).clone().with_peer_mode(
                    StreamPeerMode::Uds {
                        peer_uid,
                        current_uid,
                        auth: auth.clone(),
                    },
                ));
                let c = components.clone();
                tokio::spawn(async move {
                    serve_component_mux_connection(
                        stream,
                        c,
                        conn_fallback,
                        quic_mux::TokioMuxConfig::default(),
                    )
                    .await;
                });
            }
            Err(error) => {
                warn!(%error, "lmesh_mux_uds_accept_failed");
                sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

/// Adapter for `!Send` `quic-lite` `TokioNode` streams in `LocalSet`, routing
/// [`mesh::ComponentDirectory`] components first and rewinding into `fallback` otherwise.
struct LmeshNodeStreamHandler {
    components: Arc<mesh::ComponentDirectory>,
    fallback: Arc<RegistryStreamHandler>,
}

impl StreamHandler for LmeshNodeStreamHandler {
    fn accept<'a>(
        &'a self,
        stream: &'a mut dyn AcceptedStream,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + 'a>> {
        Box::pin(async move {
            let (envelope, framed) = match mesh::read_envelope_prefix(&mut *stream).await {
                Ok(parts) => parts,
                Err(error) => {
                    if error.kind() == std::io::ErrorKind::InvalidData {
                        let _ = tokio::io::AsyncWriteExt::write_all(
                            stream,
                            &frpc::envelope::encode_error_header(
                                None,
                                b"invalid stream envelope header",
                            ),
                        )
                        .await;
                        let _ = tokio::io::AsyncWriteExt::shutdown(stream).await;
                        return Ok(());
                    }
                    return Err(error);
                }
            };
            let is_component = envelope
                .component()
                .is_some_and(|comp| self.components.has_component(comp));
            if is_component {
                let (_, remaining) = framed.into_parts();
                let (mut bridge_io, handler_io) = tokio::io::duplex(32 * 1024);
                let boxed: Box<dyn mesh::MeshStream> = Box::new(handler_io);
                let framed_owned = mesh::FramedStream::new(boxed, remaining);
                let (_, comp_res) = tokio::join!(
                    tokio::io::copy_bidirectional(stream, &mut bridge_io),
                    self.components.serve_framed_stream(envelope, framed_owned),
                );
                return comp_res.map_err(std::io::Error::other);
            }
            let mut rewound = mesh::rewind_envelope(envelope, framed);
            self.fallback.serve(&mut rewound).await
        })
    }
}

fn resolve_relative_path(path: PathBuf) -> Result<PathBuf> {
    let path = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()
            .context("failed to resolve current working directory")?
            .join(path)
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    Ok(path)
}

// The control socket uses flat FVal4; the registry and QUIC use FVal2.
// Only the routing/authentication header goes through ssh-mesh's
// TaggedRecord adapter. Never project application fields into JSON.
fn control_request(bytes: &[u8]) -> Result<(mesh::tagged::TaggedRecord, Vec<u8>)> {
    use fval::flat::{Flat, Kind};
    use fval::wire::Encoder;
    let parse = || -> fval::Result<_> {
        let flat = Flat::from_bytes(bytes)?;
        flat.validate_all()?;
        let root = flat.root();
        let mut header = Encoder::to_vec();
        let mut wire = Encoder::to_vec();
        header.begin_tagged()?;
        wire.begin_tagged()?;
        let mut seen = 0u16;
        for i in 0..root.len()? {
            let (key, value) = root.pair_at(i)?;
            let tag = key.as_u64()?;
            if tag > 12 || tag == 0 || seen & (1 << tag) != 0 {
                return Err(fval::Error::Invalid);
            }
            seen |= 1 << tag;
            match tag {
                4 if value.kind()? == Kind::List => {}
                5 if matches!(value.kind()?, Kind::Tagged | Kind::Map) => {}
                10 if value.kind()? == Kind::Bytes => {}
                4..=7 | 10 => return Err(fval::Error::Invalid),
                11 => continue, // bearer-local extensions
                _ => {
                    header.u64(tag)?;
                    value.to_wire(&mut header)?;
                }
            }
            // Delegation is consumed here; the destination is consumed by
            // routing. Local methods that take `to` use the original packet.
            if tag != 9 && tag != 12 {
                wire.u64(tag)?;
                value.to_wire(&mut wire)?;
            }
        }
        header.end()?;
        wire.end()?;
        Ok((header.finish_vec(), wire.finish_vec()))
    };
    let (header, wire) = parse().map_err(|e| anyhow::anyhow!("invalid control request: {e:?}"))?;
    Ok((mesh::cbor::decode_record(&header)?, wire))
}

fn flat_reply(bytes: &[u8], id: u64) -> Result<Vec<u8>> {
    let reply = frpc::envelope::decode_any(bytes).context("invalid FVal2 reply")?;
    anyhow::ensure!(reply.id == Some(id), "uncorrelated FVal reply");
    anyhow::ensure!(reply.result.is_some() ^ reply.error.is_some(), "invalid terminal reply");
    fval::flat::from_wire_value(bytes).map_err(|e| anyhow::anyhow!("invalid FVal reply: {e:?}"))
}

async fn handle_seqpacket_connection(
    stream: mesh::seqpacket::UnixSeqpacket,
    handler: LmeshCborHandler,
    peer_uid: u32,
    current_uid: u32,
    auth: Arc<mesh::auth::AuthConfig>,
) -> Result<()> {
    while let Some(packet) = stream.recv_packet().await? {
        anyhow::ensure!(
            packet.fds.is_empty(),
            "lmesh control requests do not accept file descriptors"
        );
        let (mut record, wire) = control_request(&packet.bytes)?;
        let kind = record.kind()?;
        let id = record.id.clone();
        let delegated = record.from.take();
        let peer = match auth.resolve_uds_peer(peer_uid, current_uid, delegated.as_ref()) {
            Ok(peer) => peer,
            Err(reason) => {
                if matches!(kind, mesh::tagged::RecordKind::Request)
                    && let Some(req_id) = id
                {
                    let err = mesh::wire::response_error(
                        req_id,
                        serde_json::json!({ "message": reason }),
                    );
                    stream.send_cbor_record(&err, &[]).await?;
                }
                continue;
            }
        };
        let ctx = CallContext::local_peer(peer);
        if let Some(request_id) = id.as_ref().and_then(serde_json::Value::as_u64) {
            if let Some(destination) = record.to.as_ref().and_then(serde_json::Value::as_str)
                && !record_keeps_to_as_local_argument(&record)
            {
                if !ctx.is_authenticated() {
                    let err = mesh::wire::response_error(request_id.into(),
                        serde_json::json!({"message": "unauthorized: authentication required"}));
                    stream.send_fval_record(&err, &[]).await?;
                    continue;
                }
                let timeout = std::time::Duration::from_millis(record.timeout.unwrap_or(10_000));
                match handler.service.forward_wire(destination, &wire, timeout).await
                    .and_then(|bytes| flat_reply(&bytes, request_id))
                {
                    Ok(bytes) => stream.send_packet(&bytes, &[]).await?,
                    Err(e) => {
                        let err = mesh::wire::response_error(request_id.into(),
                            serde_json::json!({"error": format!("{e:#}"), "to": destination}));
                        stream.send_fval_record(&err, &[]).await?;
                    }
                }
                continue;
            }
            if record.to.is_none()
                && let mesh::tagged::NameOrTag::Tag(component) = record.component
                && matches!(record.method, mesh::tagged::NameOrTag::Tag(_))
                && !is_discovery_nodes_record(&record)
                && !handler.components.has_component(frpc::envelope::Name::Tag(component.into()))
            {
                let Some(reply) = handler.dispatch_numbered(&wire, ctx).await else {
                    let err = mesh::wire::response_error(
                        request_id.into(),
                        serde_json::json!({ "message": "unknown component or method" }),
                    );
                    stream.send_fval_record(&err, &[]).await?;
                    continue;
                };
                stream.send_packet(&flat_reply(&reply, request_id)?, &[]).await?;
                continue;
            }
        }
        // Named gateway calls and passive components use the ssh-mesh adapter.
        let mut record = mesh::cbor::decode_flat_record(&packet.bytes)?;
        record.from = None;
        let response = if record.to.is_some() {
            handler.forward_record_with_context(record, ctx).await?
        } else {
            handler.handle_record_with_context(record, ctx).await?
        };
        match (kind, response) {
            (mesh::tagged::RecordKind::Request, Some(response)) => {
                anyhow::ensure!(response.id == id, "uncorrelated lmesh CBOR response");
                stream.send_cbor_record(&response, &[]).await?;
            }
            (mesh::tagged::RecordKind::Message, None) => {}
            _ => anyhow::bail!("invalid lmesh CBOR request/response pairing"),
        }
    }
    Ok(())
}

#[derive(Clone)]
struct LmeshCborHandler {
    service: Arc<LmeshService>,
    components: Arc<mesh::ComponentDirectory>,
    registry: Arc<Registry>,
}

impl LmeshCborHandler {
    fn new(
        service: Arc<LmeshService>,
        external_radio: bool,
        extend: impl FnOnce(&Registry),
    ) -> Self {
        let components = Arc::new(mesh::ComponentDirectory::from_static(
            LMESH_COMPONENTS,
            service.clone(),
        ));
        let registry = linux_registry(
            service.clone(),
            Arc::downgrade(&components),
            external_radio,
            extend,
        );
        Self {
            service,
            components,
            registry,
        }
    }

    /// Dispatch one request through the registry, by number. `context` says
    /// whether the caller is the local control socket or a network peer.
    async fn dispatch_numbered(&self, request: &[u8], context: CallContext) -> Option<Vec<u8>> {
        self.registry.dispatch(request, true, context).await
    }
}

/// Edge translation for a gateway that addresses a common ssh-mesh method by
/// text name (for example `mesh mesh-init`-style `mesh.initialize`): rewrite it
/// to its number, so only the numeric registry dispatches.
fn number_common_names(mut record: mesh::tagged::TaggedRecord) -> mesh::tagged::TaggedRecord {
    use mesh::tagged::NameOrTag;
    let (NameOrTag::Name(_) | NameOrTag::Tag(_), NameOrTag::Name(_)) =
        (&record.component, &record.method)
    else {
        return record;
    };
    let name = match (&record.component, &record.method) {
        (NameOrTag::Name(component), NameOrTag::Name(method)) if !component.is_empty() => {
            format!("{component}.{method}")
        }
        (_, NameOrTag::Name(method)) => method.clone(),
        _ => return record,
    };
    if let Some((component, method)) = mesh::registry::common_method_identity(&name) {
        record.component = NameOrTag::Tag(component as u32);
        record.method = NameOrTag::Tag(method as u32);
    }
    record
}

/// [`number_common_names`] for a raw header: `None` when it needs no change.
fn number_common_names_in_header(header: &[u8]) -> Option<Vec<u8>> {
    let record = mesh::cbor::decode_record(header).ok()?;
    let numbered = number_common_names(record.clone());
    (numbered.component != record.component || numbered.method != record.method)
        .then(|| mesh::cbor::encode_record(&numbered).ok())
        .flatten()
}

/// Host methods answered directly by [`host_component_response`].
/// The host identity and settings methods every Linux node answers.
const COMMON_HOST_METHODS: &[Method] = &[
    methods::STATUS,
    methods::SETTINGS_GET,
    methods::SETTINGS_SET,
    methods::SETTINGS_LIST,
    methods::TELEMETRY_DEVICE,
];

const HOST_METHODS: &[Method] = &[
    methods::STATUS,
    methods::SETTINGS_GET,
    methods::SETTINGS_SET,
    methods::SETTINGS_LIST,
    methods::RADIO_TX,
    methods::RADIO_CONTROL,
    methods::RADIO_SNAPSHOT,
    methods::RADIO_RESET_COUNTERS,
    methods::NAN_PAIR_WAKEUP,
    methods::TELEMETRY_DEVICE,
];

const fn lmesh(
    component: u64,
    component_name: &'static str,
    method: u64,
    name: &'static str,
) -> Method {
    Method::new(component, component_name, method, name)
}

/// Methods answered by the lmesh request adapter ([`decode_common_fields`]
/// and `LmeshService::handle_request`): the common methods Linux implements
/// plus the Linux-only and development methods.
const REQUEST_METHODS: &[Method] = &[
    methods::TRANSPORT_SET,
    methods::DISCOVERY_ACTIVE,
    methods::NAN_WAKEUP,
    methods::TELEMETRY_NAN_STATUS,
    lmesh(4, "lmesh", 8, "send"),
    lmesh(4, "lmesh", 10, "messages.history"),
    lmesh(221, "link", 30, "steer"),
    lmesh(224, "object", 30, "nan.dry_run"),
    lmesh(5, "wifi", 30, "interface.list"),
    lmesh(5, "wifi", 31, "interface.up"),
    lmesh(5, "wifi", 32, "interface.channel"),
    lmesh(5, "wifi", 37, "ap.start_open"),
    lmesh(5, "wifi", 38, "ap.stop"),
    lmesh(5, "wifi", 40, "sta.join_open"),
    lmesh(5, "wifi", 41, "sta.configure_ipv4"),
];

/// How a registered Linux method is executed.
#[derive(Clone, Copy)]
enum Executor {
    Host,
    Request,
}

/// A registered Linux handler: decode the tagged request, run it against the
/// service, and answer with a correlated tagged record. A handler that
/// returns `None` leaves the dispatcher to answer the shared numeric error.
#[derive(Clone)]
struct LinuxHandler {
    service: Arc<LmeshService>,
    executor: Executor,
}

impl Handler for LinuxHandler {
    fn call<'a>(&'a self, call: Call<'a>) -> Reply<'a> {
        Box::pin(async move {
            let id = serde_json::Value::from(call.record.id?);
            let response = match self.executor {
                Executor::Host => host_component_response(&self.service, call.record)?,
                Executor::Request => match decode_linux_fields(&call.record)
                    .unwrap_or_else(|| decode_common_fields(call.record)) {
                    Ok(request) => self.service.handle_request(request).await,
                    Err(error) => {
                        mesh::protocol::Response::err(format!("invalid request: {error}"))
                    }
                },
            };
            let response = if response.success {
                mesh::wire::response_ok(id, response.data.unwrap_or(serde_json::Value::Null))
            } else {
                mesh::wire::response_error(
                    id,
                    serde_json::json!({
                        "message": response.error.unwrap_or_else(|| "Unknown error".to_owned()),
                    }),
                )
            };
            mesh::cbor::encode_record(&response).ok()
        })
    }
}

/// The registry for one lmesh service: every method Linux implements, and
/// nothing else. `battery`, `power.snapshot`, `memory.snapshot` and the BLE
/// scan/connect methods have no Linux source today and are not registered.
fn linux_registry(
    service: Arc<LmeshService>,
    components: std::sync::Weak<mesh::ComponentDirectory>,
    external_radio: bool,
    extend: impl FnOnce(&Registry),
) -> Arc<Registry> {
    Arc::new_cyclic(|this: &std::sync::Weak<Registry>| {
        let registry = Registry::new();
        // With an external radio the executable registers every radio-facing method
        // (and Linux has no extensions beyond the common API); only the host
        // identity methods remain here.
        let host: &[Method] = if external_radio { COMMON_HOST_METHODS } else { HOST_METHODS };
        let request: &[Method] = if external_radio { &[] } else { REQUEST_METHODS };
        for (list, executor) in [(host, Executor::Host), (request, Executor::Request)] {
            for method in list {
                let handler = LinuxHandler {
                    service: service.clone(),
                    executor,
                };
                let needs_auth = matches!(
                    *method,
                    methods::SETTINGS_SET
                        | methods::RADIO_TX
                        | methods::RADIO_CONTROL
                        | methods::RADIO_RESET_COUNTERS
                        | methods::NAN_PAIR_WAKEUP
                        | methods::TRANSPORT_SET
                ) || (!external_radio
                    && method.component == 5
                    && matches!(method.method, 31 | 32 | 37 | 38 | 40 | 41));
                let registered = if needs_auth {
                    registry.register(*method, Authorized(handler))
                } else {
                    registry.register(*method, handler)
                };
                assert!(registered, "lmesh method registered twice or table full");
            }
        }
        register_telemetry(&registry, &service, external_radio);
        assert!(
            registry.register(
                methods::SERVICES,
                ServicesHandler {
                    registry: this.clone(),
                    components,
                },
            ),
            "services registered twice"
        );
        assert!(
            registry.register_stream(
                methods::DISCOVERY_NODES,
                DiscoveryNodesHandler {
                    service: service.clone(),
                    registry: this.clone(),
                },
            ),
            "discovery.nodes registered twice"
        );
        register_common_methods(&registry);
        extend(&registry);
        registry
    })
}

/// The telemetry methods Linux has a source for, each an ordinary registered
/// handler returning its generated struct (`API.md`). `bearers`, `power` and
/// `runtime` have no Linux source and are not registered.
fn register_telemetry(registry: &Registry, service: &Arc<LmeshService>, external_radio: bool) {
    use crate::rpc_router as api;
    macro_rules! typed {
        ($method:expr, $request:ty, $call:ident) => {{
            let service = service.clone();
            assert!(
                registry.register(
                    $method,
                    TypedHandler::new(move |_: $request, _: CallContext| {
                        let service = service.clone();
                        async move { service.$call() }
                    }),
                ),
                "telemetry method registered twice"
            );
        }};
    }
    if !external_radio {
        typed!(methods::TELEMETRY_NOW_METRICS, api::TelemetryNowRequest, telemetry_now);
        typed!(methods::TELEMETRY_NAN_METRICS, api::TelemetryNanRequest, telemetry_nan);
        typed!(methods::TELEMETRY_UDP6_METRICS, api::TelemetryUdp6Request, telemetry_udp6);
        typed!(
            methods::TELEMETRY_WIFI_LINK_METRICS,
            api::TelemetryWifiLinkRequest,
            telemetry_wifi_link
        );
    }
    typed!(methods::TELEMETRY_MEMORY, api::TelemetryMemoryRequest, telemetry_memory);
    let quic = service.clone();
    assert!(
        registry.register(
            methods::TELEMETRY_QUIC_METRICS,
            TypedHandler::new(move |_: api::TelemetryQuicRequest, _: CallContext| {
                let service = quic.clone();
                async move { service.telemetry_quic().await }
            }),
        ),
        "telemetry.quic registered twice"
    );
    let associations = service.clone();
    assert!(
        registry.register(
            methods::TELEMETRY_QUIC_ASSOCIATIONS,
            TypedHandler::new(move |_: api::TelemetryQuicAssociationsRequest, _: CallContext| {
                let service = associations.clone();
                async move { service.telemetry_quic_associations().await }
            }),
        ),
        "telemetry.quic_associations registered twice"
    );
    let bearers = service.clone();
    assert!(
        registry.register(
            methods::TELEMETRY_BEARERS,
            TypedHandler::new(move |_: api::TelemetryBearersRequest, _: CallContext| {
                let service = bearers.clone();
                async move { service.telemetry_bearers().await }
            }),
        ),
        "telemetry.bearers registered twice"
    );
}

/// The common ssh-mesh methods (`mesh.*`, `trace.*`) dispatch by CBOR.
/// `mesh.lifecycle` is local-only and authenticated;
/// `trace.set_level` requires an authenticated caller.
fn register_common_methods(registry: &Registry) {
    for (component, method, name) in mesh::registry::COMMON_METHODS {
        let (component_name, method_name) = name.split_once('.').unwrap_or(("", name));
        let handler = CommonHandler;
        let method = Method::new(*component, component_name, *method, method_name);
        let registered = if *name == "mesh.lifecycle" {
            registry.register(method, LocalOnly(Authorized(handler)))
        } else if *name == "trace.set_level" {
            registry.register(method, Authorized(handler))
        } else {
            registry.register(method, handler)
        };
        assert!(registered, "common method registered twice");
    }
}

/// Passive `probe` component (`# \`probe\` API (8)`), instantiated lazily on
/// the first `probe.start` unary request or `probe.handler` stream.
struct ProbeComponentHandler(Arc<LmeshService>);

#[async_trait::async_trait]
impl mesh::ComponentHandler for ProbeComponentHandler {
    async fn call_cbor(
        &self,
        method: mesh::MethodCall<'_>,
        fields_cbor: &[u8],
    ) -> Result<Vec<u8>> {
        if method.name != "start" && method.id != Some(1) {
            anyhow::bail!("unsupported unary probe method `{}`", method.name);
        }
        let request = quic_tools::decode_probe_fields(fields_cbor)
            .context("invalid probe.start request fields")?;
        let peer = request
            .peer
            .context("probe.start requires a target `peer` URI")?;
        let mut outbound = request;
        outbound.peer = None;
        let started = std::time::Instant::now();
        let timeout = std::time::Duration::from_millis(quic_tools::probe_timeout_ms(
            method.timeout_ms,
            request.total_bytes(),
        ));
        let outcome = self.0.probe_exchange(peer.as_str(), outbound, timeout).await;
        let (success, received, elapsed) = match outcome {
            Ok(result) => (true, result.bytes, result.elapsed_us),
            Err(_) => (
                false,
                0,
                started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64,
            ),
        };
        let mut out = vec![0u8; 160];
        let used =
            quic_tools::encode_probe_result_value(request, success, received, elapsed, &mut out)
                .context("failed to encode probe.start result")?;
        out.truncate(used);
        Ok(out)
    }

    async fn open_stream(
        &self,
        method: mesh::MethodCall<'_>,
        envelope: mesh::OwnedEnvelope,
        mut stream: mesh::FramedStream<Box<dyn mesh::MeshStream>>,
    ) -> Result<()> {
        if method.name != "handler" && method.id != Some(2) {
            anyhow::bail!("unsupported stream probe method `{}`", method.name);
        }
        let record = envelope.record().context("invalid probe.handler envelope")?;
        let req_id = record.id.context("probe.handler envelope missing id")?;
        quic_tools::serve_framed_probe_stream(req_id, record.fields, &mut stream)
            .await
            .context("probe.handler stream failed")
    }
}

fn create_probe_component(service: &Arc<LmeshService>) -> Arc<dyn mesh::ComponentHandler> {
    Arc::new(ProbeComponentHandler(Arc::clone(service)))
}

/// Passively registered `lmesh` components in `.rodata`. Zero component handlers
/// are instantiated at boot; each `create` function runs only on the first matching request.
const LMESH_COMPONENTS: &[mesh::StaticComponent<Arc<LmeshService>>] = &[mesh::StaticComponent {
    spec: &quic_tools::COMPONENT_PROBE,
    create: create_probe_component,
}];

/// Dispatch `discovery.active` through `registry` so either an internal or
/// external radio owner handles the solicitation.
async fn dispatch_local_discovery_active(registry: &Registry) -> bool {
    let mut wire = [0; 48];
    let Some(len) = frpc::envelope::encode_numeric_empty_request(
        methods::DISCOVERY_ACTIVE.component, methods::DISCOVERY_ACTIVE.method, 1, &mut wire,
    ) else {
        return false;
    };
    registry
        .dispatch(&wire[..len], true, CallContext::local())
        .await
        .is_some_and(|raw| frpc::envelope::decode_any(&raw).is_some_and(|reply| {
            reply.id == Some(1) && reply.result.is_some() && reply.error.is_none()
        }))
}

fn is_discovery_nodes_record(record: &mesh::tagged::TaggedRecord) -> bool {
    use mesh::tagged::NameOrTag;
    match (&record.component, &record.method) {
        (NameOrTag::Tag(6), NameOrTag::Tag(9)) => true,
        (NameOrTag::Name(c), NameOrTag::Name(m)) => {
            (c == "discovery" && m == "nodes") || (c.is_empty() && m == "discovery.nodes")
        }
        _ => false,
    }
}

fn unary_discovery_nodes_wants_active(record: &mesh::tagged::TaggedRecord) -> bool {
    use mesh::tagged::NameOrTag;
    let duration_zero = record.env.iter().any(|(k, v)| {
        (matches!(k, NameOrTag::Tag(1))
            || matches!(k, NameOrTag::Name(n) if n == "duration_ms"))
            && v.as_u64() == Some(0)
    });
    if duration_zero {
        return false;
    }
    record.env.iter().any(|(k, v)| {
        (matches!(k, NameOrTag::Tag(3))
            || matches!(k, NameOrTag::Name(n) if n == "active"))
            && v.as_bool() == Some(true)
    })
}

/// Original announcement records and receiver metadata, using the same
/// retained/live response source as Android and the same wire as ESP.
#[derive(Clone)]
struct DiscoveryNodesHandler {
    service: Arc<LmeshService>,
    registry: std::sync::Weak<Registry>,
}

impl MethodStreamHandler for DiscoveryNodesHandler {
    fn open<'a>(&'a self, call: Call<'a>) -> OpenStreamFuture<'a> {
        Box::pin(async move {
            let options = dmesh_discovery::discovery_nodes::Options::decode(call.record.fields)?;
            if call.record.to.is_some() || call.record.params.is_some() {
                return None;
            }
            // Snapshot/subscription creation precedes solicitation.
            let (header, source) = dmesh_discovery::nodes::open_stream(
                self.service.discovery_engine().clone(),
                call.record.id?,
                options,
                true,
            )?;
            if options.active && options.duration_ms != 0 {
                if let Some(registry) = self.registry.upgrade() {
                    let _ = dispatch_local_discovery_active(&registry).await;
                } else {
                    let _ = self
                        .service
                        .handle_request(crate::mesh_core::Request::DiscoveryActive {
                            medium: None,
                            to: None,
                        })
                        .await;
                }
            }
            Some(StreamOutcome::Nodes { header, source })
        })
    }
}

/// `services`: the methods this service's registry and passive [`mesh::ComponentDirectory`]
/// hold, as `[component, method, name]` rows. Inspecting passive component specs never
/// instantiates their handlers.
#[derive(Clone)]
struct ServicesHandler {
    registry: std::sync::Weak<Registry>,
    components: std::sync::Weak<mesh::ComponentDirectory>,
}

impl Handler for ServicesHandler {
    fn call<'a>(&'a self, call: Call<'a>) -> Reply<'a> {
        Box::pin(async move {
            let id = mesh::cbor::decode_record(call.data).ok()?.id?;
            let registry = self.registry.upgrade()?;
            let mut rows: Vec<(u64, u64, String)> = registry
                .methods()
                .into_iter()
                .map(|m| (m.component, m.method, m.wire_name()))
                .collect();
            if let Some(components) = self.components.upgrade() {
                rows.extend(components.catalog_rows());
            }
            rows.sort_by_key(|(c, m, _)| (*c, *m));
            rows.dedup_by_key(|(c, m, _)| (*c, *m));
            let services = serde_json::Value::Array(
                rows.into_iter()
                    .map(|(c, m, name)| serde_json::json!([c, m, name]))
                    .collect(),
            );
            mesh::cbor::encode_record(&mesh::wire::response_ok(id, services)).ok()
        })
    }
}

/// ssh-mesh's common methods, dispatched by number as tagged CBOR.
#[derive(Clone, Copy)]
struct CommonHandler;

impl Handler for CommonHandler {
    fn call<'a>(&'a self, call: Call<'a>) -> Reply<'a> {
        Box::pin(async move {
            COMMON_REGISTRY
                .dispatch_cbor(call.data)
                .await
                .ok()
                .flatten()
        })
    }
}

impl LmeshCborHandler {
    async fn handle_record_with_context(
        &self,
        record: mesh::tagged::TaggedRecord,
        context: CallContext,
    ) -> Result<Option<mesh::tagged::TaggedRecord>> {
        let id = record
            .id
            .clone()
            .context("tagged-CBOR request missing id")?;
        if is_discovery_nodes_record(&record) {
            if unary_discovery_nodes_wants_active(&record) {
                let _ = dispatch_local_discovery_active(&self.registry).await;
            }
            let view = self.service.discovery_engine().discovered_view();
            return Ok(Some(mesh::wire::response_ok(
                id,
                dmesh_discovery::discovery::inventory_json(&view),
            )));
        }
        let comp_name = match &record.component {
            mesh::tagged::NameOrTag::Name(s) => frpc::envelope::Name::Text(s.as_bytes()),
            mesh::tagged::NameOrTag::Tag(t) => frpc::envelope::Name::Tag(u64::from(*t)),
        };
        if self.components.has_component(comp_name) {
            return mesh::wire::TaggedRecordHandler::handle_record(&*self.components, record).await;
        }
        let request = mesh::cbor::encode_record(&number_common_names(record))?;
        let Some(response) = self.dispatch_numbered(&request, context).await else {
            return Ok(Some(mesh::wire::response_error(
                id,
                serde_json::json!({ "message": "unknown component or method" }),
            )));
        };
        Ok(Some(mesh::cbor::decode_record(&response)?))
    }

    async fn forward_record_with_context(
        &self,
        mut record: mesh::tagged::TaggedRecord,
        context: CallContext,
    ) -> Result<Option<mesh::tagged::TaggedRecord>> {
        // `to` normally selects a remote QUIC destination.  For the active
        // discovery service it instead identifies the exact local bearer
        // path under test, so preserve it for `Request::DiscoveryActive`.
        if record_keeps_to_as_local_argument(&record) {
            return self.handle_record_with_context(record, context).await;
        }
        let id = record
            .id
            .clone()
            .context("tagged-CBOR request missing id")?;
        if !context.is_authenticated() {
            return Ok(Some(mesh::wire::response_error(
                id,
                serde_json::json!({ "message": "unauthorized: authentication required" }),
            )));
        }
        let destination = record
            .to
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .context("tagged-CBOR destination must be a discovered node identity")?
            .to_owned();
        // The remote terminal executes the original request locally. `to` is
        // route selection at this HTTP/QUIC boundary, never a recursively
        // forwarded application field.
        record.to = None;
        let wire = mesh::cbor::encode_record(&record)?;
        // The caller's `timeout` bounds the whole directed exchange; the
        // remote gets the same allowance in the record it receives.
        let response = match record.timeout {
            Some(timeout) => {
                self.service
                    .forward_tagged_record_with_timeout(
                        &destination,
                        &wire,
                        std::time::Duration::from_millis(timeout),
                    )
                    .await
            }
            None => self.service.forward_tagged_record(&destination, &wire).await,
        };
        match response {
            Ok(response) if response.id == Some(id.clone()) => Ok(Some(response)),
            Ok(_) => Ok(Some(mesh::wire::response_error(
                id,
                serde_json::json!({"error": "directed QUIC response ID mismatch"}),
            ))),
            Err(error) => Ok(Some(mesh::wire::response_error(
                id,
                // Preserve the frame-adapter cause (including its bounded
                // transmit/receive and QUIC bootstrap counters) in the HTTP
                // result.  The outer context alone cannot distinguish a
                // handler problem from a path/connection failure.
                serde_json::json!({"error": format!("{error:#}"), "to": destination}),
            ))),
        }
    }
}

#[async_trait::async_trait]
impl mesh::wire::TaggedRecordHandler for LmeshCborHandler {
    async fn handle_record(
        &self,
        record: mesh::tagged::TaggedRecord,
    ) -> Result<Option<mesh::tagged::TaggedRecord>> {
        let uid = unsafe { libc::getuid() };
        self.handle_record_with_context(
            record,
            CallContext::local_peer(mesh::auth::PeerIdentity::from_uid(uid)),
        )
        .await
    }

    async fn forward_record(
        &self,
        record: mesh::tagged::TaggedRecord,
    ) -> Result<Option<mesh::tagged::TaggedRecord>> {
        let uid = unsafe { libc::getuid() };
        self.forward_record_with_context(
            record,
            CallContext::local_peer(mesh::auth::PeerIdentity::from_uid(uid)),
        )
        .await
    }
}

fn record_keeps_to_as_local_argument(record: &mesh::tagged::TaggedRecord) -> bool {
    use mesh::tagged::NameOrTag;
    [methods::DISCOVERY_ACTIVE, methods::NAN_WAKEUP].iter().any(|m| {
        let matches = |key: &NameOrTag, tag: u64, name: &str| match key {
            NameOrTag::Tag(n) => u64::from(*n) == tag,
            NameOrTag::Name(s) => s == name,
        };
        matches(&record.component, m.component, m.component_name)
            && matches(&record.method, m.method, m.method_name)
    })
}

/// Decode shared host operations directly from the borrowed FVal2 envelope.
fn host_component_response(
    service: &crate::mesh_core::LmeshService,
    record: frpc::envelope::Record<'_>,
) -> Option<mesh::protocol::Response> {
    use dmesh_discovery::control::{self, Request};
    use dmesh_rawnan::raw_wifi::{self, RawWifiInterface, RawWifiLabRequest};
    use frpc::envelope::Name;
    use mesh::protocol::Response;

    let (Name::Tag(component), Name::Tag(method)) = (record.component?, record.method?)
    else {
        return None;
    };
    let response = match (component, method) {
        // Connection diagnostics (`services` is `ServicesHandler`).
        (
            crate::rpc_router::DIAGNOSTIC_COMPONENT,
            crate::rpc_router::DIAGNOSTIC_STATUS_METHOD,
        ) => service.host_status(),
        // Common control-plane settings, backed by the shared settings store.
        (control::CONTROL_COMPONENT, control::SETTINGS_GET | control::SETTINGS_SET | control::SETTINGS_LIST) =>
            match control::decode_record(record) {
                Some(Request::SettingsGet { key }) => host_settings_get(std::str::from_utf8(key).ok()),
                Some(Request::SettingsSet { key, value }) => host_settings_set(
                    std::str::from_utf8(key).ok(), std::str::from_utf8(value).ok()),
                Some(Request::SettingsList) => host_settings_list(),
                _ => Response::err("invalid settings request"),
            },
        // Raw-radio laboratory surface.
        (
            dmesh_rawnan::raw_wifi::RAW_WIFI_COMPONENT,
            dmesh_rawnan::raw_wifi::RAW_WIFI_METHOD_TX,
        ) => match raw_wifi::decode_raw_wifi_tx_record(record) {
            Ok(tx) => service.host_radio_tx_local(
                (tx.interface == RawWifiInterface::Ap).then(|| "ap".to_owned()),
                tx.channel, tx.frame, raw_wifi_rate_mbps(tx.rate as u64)),
            Err(e) => Response::err(e),
        },
        (
            dmesh_rawnan::raw_wifi::RAW_WIFI_COMPONENT,
            dmesh_rawnan::raw_wifi::RAW_WIFI_METHOD_CONTROL,
        ) => match raw_wifi::decode_raw_wifi_handler_record(record) {
            Ok(RawWifiLabRequest::Control(fields)) => service.host_radio_control(&fields),
            _ => Response::err("invalid radio.control request"),
        },
        (
            dmesh_rawnan::raw_wifi::RAW_WIFI_COMPONENT,
            dmesh_rawnan::raw_wifi::RAW_WIFI_METHOD_SNAPSHOT,
        ) => service.host_radio_snapshot(),
        (
            dmesh_rawnan::raw_wifi::RAW_WIFI_COMPONENT,
            dmesh_rawnan::raw_wifi::RAW_WIFI_METHOD_RESET_COUNTERS,
        ) => service.host_radio_reset_counters(),
        // Directed pairing wake.
        (
            dmesh_discovery::announce::ANNOUNCE_COMPONENT,
            dmesh_discovery::announce::ANNOUNCE_NAN_PAIR_WAKEUP,
        ) => match dmesh_discovery::announce::decode_nan_pair_wakeup_request(record) {
            Some(to) => service.host_pair_wakeup(&wake_target(to)),
            None => mesh::protocol::Response::err("nan.pair_wakeup requires to"),
        },
        // Host identity.
        (
            crate::rpc_router::TELEMETRY_COMPONENT,
            crate::rpc_router::DEVICE_METHOD,
        ) => host_device_telemetry(),
        _ => return None,
    };
    Some(response)
}

/// The host settings file: an explicit path wins over the service home.
fn host_settings_store() -> Result<crate::settings::FileSettings, String> {
    let path = std::env::var_os("DMESH_SETTINGS_FILE")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .map(|home| std::path::PathBuf::from(home).join("etc/settings.conf"))
        })
        .ok_or_else(|| "no settings file: set DMESH_SETTINGS_FILE".to_owned())?;
    Ok(crate::settings::FileSettings::new(path, "linux"))
}

fn host_settings_get(key: Option<&str>) -> mesh::protocol::Response {
    let Some(key) = key else {
        return mesh::protocol::Response::err("settings.get requires key=<name>");
    };
    match host_settings_store() {
        Ok(mut store) => {
            let handler = crate::settings::SettingsHandler::new(&mut store);
            match handler.get(key) {
                Ok(value) => mesh::protocol::Response::ok_with_data(
                    serde_json::json!({"key": key, "value": value}),
                ),
                Err(error) => mesh::protocol::Response::err(error),
            }
        }
        Err(error) => mesh::protocol::Response::err(error),
    }
}

fn host_settings_set(key: Option<&str>, value: Option<&str>) -> mesh::protocol::Response {
    let (Some(key), Some(value)) = (key, value) else {
        return mesh::protocol::Response::err("settings.set requires key=<name> value=<text>");
    };
    match host_settings_store() {
        Ok(mut store) => {
            let mut handler = crate::settings::SettingsHandler::new(&mut store);
            match handler.set(key, value) {
                Ok(()) => mesh::protocol::Response::ok_with_data(
                    serde_json::json!({"key": key, "set": true}),
                ),
                Err(error) => mesh::protocol::Response::err(error),
            }
        }
        Err(error) => mesh::protocol::Response::err(error),
    }
}

fn host_settings_list() -> mesh::protocol::Response {
    match host_settings_store() {
        Ok(mut store) => {
            let handler = crate::settings::SettingsHandler::new(&mut store);
            match handler.list() {
                Ok(entries) => mesh::protocol::Response::ok_with_data(serde_json::json!({
                    "entries": entries
                        .into_iter()
                        .map(|(key, value)| serde_json::json!({"key": key, "value": value}))
                        .collect::<Vec<_>>(),
                })),
                Err(error) => mesh::protocol::Response::err(error),
            }
        }
        Err(error) => mesh::protocol::Response::err(error),
    }
}

/// Map the shared raw-rate enum onto a physical Mbps value. `0` is Auto.
fn raw_wifi_rate_mbps(rate: u64) -> Option<u8> {
    match rate {
        1 => Some(6),
        2 => Some(9),
        3 => Some(12),
        4 => Some(18),
        5 => Some(24),
        6 => Some(36),
        7 => Some(48),
        8 => Some(54),
        _ => None,
    }
}

fn wake_target([a, b, c, d, e, f]: [u8; 6]) -> String {
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}

/// Host service identity for the shared firmware-identity surface.
fn host_device_telemetry() -> mesh::protocol::Response {
    mesh::protocol::Response::ok_with_data(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "cpu_type": std::env::consts::ARCH,
        "role": "linux",
        "total_ram_bytes": dmesh_discovery::host_total_ram_bytes(),
    }))
}

// Decode Linux-only methods from the borrowed FVal fields. Common methods
// have their own adapters and must not be claimed by this dispatcher.
fn decode_linux_fields(
    record: &frpc::envelope::Record<'_>,
) -> Option<Result<crate::mesh_core::Request>> {
    use crate::mesh_core::{Request, api::*};
    use frpc::envelope::Name;
    use fval::wire::op;
    let (Name::Tag(component), Name::Tag(method)) = (record.component?, record.method?) else {
        return None;
    };
    let fields = record.fields.unwrap_or(&[op::TAGGED, op::BREAK]);
    macro_rules! decode {
        ($ty:ty) => {
            match <$ty>::decode_cbor(fields) {
                Ok(req) => req,
                Err(err) => return Some(Err(anyhow::Error::msg(err))),
            }
        };
    }
    macro_rules! required {
        ($value:expr) => {
            match $value {
                Some(v) => v,
                None => return Some(Err(anyhow::anyhow!("{} is required", stringify!($value)))),
            }
        };
    }
    Some(Ok(match (component, method) {
        (4, 8) => {
            let r = decode!(LmeshSendRequest);
            Request::Send { radio: r.radio, destination: r.destination, payload: required!(r.payload) }
        }
        (4, 10) => {
            let r = decode!(LmeshMessagesHistoryRequest);
            Request::MessagesHistory { keys: r.keys, limit: r.limit.map(|n| n.min(usize::MAX as u64) as usize) }
        }
        (221, 30) => {
            let r = decode!(LinkSteerRequest);
            Request::LinkSteer { node: r.node, radio: r.radio, reason: r.reason }
        }
        (224, 30) => {
            let r = decode!(ObjectNanDryRunRequest);
            return Some((|| Ok(Request::ObjectNanDryRun {
                image_size: r.image_size.context("image_size is required")?.try_into()?,
                mtu: r.mtu.map(usize::try_from).transpose()?,
            }))());
        }
        (5, 30) => Request::WifiInterfaceList,
        (5, 31) => Request::WifiInterfaceUp { iface: decode!(WifiInterfaceUpRequest).iface },
        (5, 32) => {
            let r = decode!(WifiInterfaceChannelRequest);
            Request::WifiInterfaceChannel { iface: r.iface, channel: required!(r.channel) }
        }
        (5, 37) => {
            let r = decode!(WifiApStartOpenRequest);
            Request::WifiApStartOpen { iface: r.iface, ssid: r.ssid, channel: r.channel,
                ht40: r.ht40, beacon_interval_tu: r.beacon_interval_tu }
        }
        (5, 38) => Request::WifiApStop { iface: decode!(WifiApStopRequest).iface },
        (5, 40) => {
            let r = decode!(WifiStaJoinOpenRequest);
            Request::WifiStaJoinOpen { iface: r.iface, ssid: required!(r.ssid) }
        }
        (5, 41) => {
            let r = decode!(WifiStaConfigureIpv4Request);
            Request::WifiStaConfigureIpv4 { iface: r.iface, address: required!(r.address), prefix: r.prefix }
        }
        _ => return None,
    }))
}

fn decode_common_fields(record: frpc::envelope::Record<'_>) -> Result<crate::mesh_core::Request> {
    use crate::mesh_core::{Request, TransportFlagRequest, TransportKindRequest};
    use crate::rpc_router::{DiscoveryActiveRequest, TaggedCbor, TransportSetRequest};
    use dmesh_discovery::{announce, control};
    use frpc::envelope::Name;
    use fval::wire::op;
    let fields = record.fields.unwrap_or(&[op::TAGGED, op::BREAK]);
    let (Some(Name::Tag(component)), Some(Name::Tag(method))) = (record.component, record.method) else {
        anyhow::bail!("numeric method required");
    };
    Ok(match (component, method) {
        (control::CONTROL_COMPONENT, control::TRANSPORT_SET) => {
            let r = TransportSetRequest::decode_cbor(fields).map_err(anyhow::Error::msg)?;
            Request::TransportSet {
                kind: r.mode.map(TransportKindRequest::Tag),
                iface: r.iface,
                ssid: r.ssid.unwrap_or_default(),
                passphrase: r.passphrase,
                bssid: r.bssid,
                channel: r.channel,
                nan_dw_interval: r.nan_dw_interval,
                now: r.now,
                ap: r.ap,
                open: r.open.map(TransportFlagRequest::Boolean),
            }
        }
        (announce::ANNOUNCE_COMPONENT, announce::ANNOUNCE_DISCOVERY_ACTIVE) => {
            let r = DiscoveryActiveRequest::decode_cbor(fields).map_err(anyhow::Error::msg)?;
            Request::DiscoveryActive {
                medium: r.medium,
                to: record.to.and_then(|n| n.as_str()).map(str::to_owned).or(r.to),
            }
        }
        (announce::ANNOUNCE_COMPONENT, announce::ANNOUNCE_NAN_WAKEUP) => {
            let to = match record.to {
                Some(n) => n.as_str().context("invalid wake target")?.to_owned(),
                None => wake_target(announce::decode_nan_wakeup_request(record).context("invalid wake target")?),
            };
            Request::NanWakeup { to }
        }
        (crate::rpc_router::TELEMETRY_COMPONENT, crate::rpc_router::NAN_STATUS_METHOD) => Request::NanStatus,
        _ => anyhow::bail!("unsupported lmesh request"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Exercise the edge client's encoding against the daemon's wire decoder.
    fn decode_lmesh_tagged_request(record: &mesh::tagged::TaggedRecord) -> Result<crate::mesh_core::Request> {
        let wire = mesh::cbor::encode_record(record)?;
        let envelope = frpc::envelope::decode(&wire).context("invalid FVal2 request")?;
        decode_linux_fields(&envelope).unwrap_or_else(|| decode_common_fields(envelope))
    }

    fn edge_catalog() -> Arc<mesh::catalog::ResolvedCatalog> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../lmesh/resources/schema.fval");
        mesh::catalog::service_catalog_resolver().load_path("lmesh", path).unwrap()
    }

    fn test_catalog() -> Arc<mesh::tagged::TaggedSchema> {
        edge_catalog().catalog.clone()
    }

    fn public_tools_json() -> serde_json::Value {
        (*edge_catalog().tools).clone()
    }

    #[test]
    fn shared_method_names_keep_linux_fields() {
        let transport = test_catalog()
            .parse_argv(
                "transport.set",
                &["--mode=6".into(), "--iface=wlan0".into()],
            )
            .unwrap();
        assert!(matches!(
            decode_lmesh_tagged_request(&transport).unwrap(),
            crate::mesh_core::Request::TransportSet { iface: Some(iface), .. } if iface == "wlan0"
        ));
    }

    #[test]
    fn registered_methods_match_the_installed_catalog_numbers_and_names() {
        let catalog = public_tools_json();
        let tools = catalog.as_array().unwrap();
        let mut seen = std::collections::HashSet::new();
        for method in HOST_METHODS.iter().chain(REQUEST_METHODS) {
            assert!(
                seen.insert((method.component, method.method)),
                "{} is registered twice",
                method.wire_name()
            );
            let tool = tools
                .iter()
                .find(|tool| tool["name"] == method.wire_name().as_str())
                .unwrap_or_else(|| panic!("{} is missing from the edge schema", method.wire_name()));
            assert_eq!(
                tool["x-component-index"],
                method.component,
                "{}",
                method.wire_name()
            );
            assert_eq!(
                tool["x-method-index"],
                method.method,
                "{}",
                method.wire_name()
            );
        }
    }

    #[test]
    fn typed_linux_methods_match_the_installed_catalog() {
        let catalog = public_tools_json();
        let tools = catalog.as_array().unwrap();
        for method in [
            methods::TELEMETRY_NOW_METRICS,
            methods::TELEMETRY_NAN_METRICS,
            methods::TELEMETRY_UDP6_METRICS,
            methods::TELEMETRY_WIFI_LINK_METRICS,
            methods::TELEMETRY_QUIC_METRICS,
            methods::TELEMETRY_MEMORY,
        ] {
            let tool = tools
                .iter()
                .find(|tool| tool["name"] == method.wire_name().as_str())
                .unwrap_or_else(|| panic!("{} is missing from the edge schema", method.wire_name()));
            assert_eq!(
                (&tool["x-component-index"], &tool["x-method-index"]),
                (&serde_json::json!(method.component), &serde_json::json!(method.method)),
                "{}",
                method.wire_name()
            );
        }
    }

    #[test]
    fn text_named_common_methods_are_numbered_at_the_edge() {
        use mesh::tagged::{NameOrTag, TaggedRecord};
        let named = TaggedRecord {
            component: NameOrTag::Name("mesh".to_owned()),
            method: NameOrTag::Name("initialize".to_owned()),
            id: Some(serde_json::json!(1)),
            ..Default::default()
        };
        let numbered = number_common_names(named);
        assert_eq!(numbered.component, NameOrTag::Tag(2000));
        assert_eq!(numbered.method, NameOrTag::Tag(1));

        let whole_name = TaggedRecord {
            component: NameOrTag::Name(String::new()),
            method: NameOrTag::Name("trace.get_level".to_owned()),
            ..Default::default()
        };
        assert_eq!(
            number_common_names(whole_name).component,
            NameOrTag::Tag(2001)
        );

        let own = TaggedRecord {
            component: NameOrTag::Tag(7),
            method: NameOrTag::Tag(1),
            ..Default::default()
        };
        assert_eq!(number_common_names(own.clone()).component, own.component);
    }

    #[tokio::test]
    async fn common_methods_dispatch_by_number_and_private_ones_are_local_only() {
        let registry = Registry::new();
        register_common_methods(&registry);
        let request = |component: u64, method: u64| {
            mesh::cbor::encode_record(&mesh::tagged::TaggedRecord {
                component: mesh::tagged::NameOrTag::Tag(component as u32),
                method: mesh::tagged::NameOrTag::Tag(method as u32),
                id: Some(serde_json::json!(4)),
                ..Default::default()
            })
            .unwrap()
        };
        // mesh.initialize is answered for a network caller.
        let reply = registry
            .dispatch(&request(2000, 1), true, CallContext::default())
            .await
            .unwrap();
        let reply = mesh::cbor::decode_record(&reply).unwrap();
        assert_eq!(reply.id, Some(serde_json::json!(4)));
        assert!(reply.result.is_some());
        // trace.set_level is declined for a network caller, accepted locally.
        let network = registry
            .dispatch(&request(2001, 2), true, CallContext::default())
            .await
            .unwrap();
        assert!(
            frpc::envelope::decode(&network)
                .unwrap()
                .error
                .is_some()
        );
        assert_eq!(
            registry.methods().len(),
            mesh::registry::COMMON_METHODS.len()
        );
    }

    #[test]
    fn parse_announce_interval_accepts_positive_seconds() {
        assert_eq!(parse_announce_interval_secs("5"), Some(5));
        assert_eq!(parse_announce_interval_secs(" 30 "), Some(30));
    }

    #[test]
    fn parse_announce_interval_rejects_zero_and_invalid_values() {
        assert_eq!(parse_announce_interval_secs("0"), None);
        assert_eq!(parse_announce_interval_secs("nope"), None);
    }

    #[test]
    fn resolve_relative_path_uses_cwd() {
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(
            resolve_relative_path(PathBuf::from("lmesh/mesh.sock")).unwrap(),
            cwd.join("lmesh").join("mesh.sock")
        );
    }

    #[test]
    fn discovery_nodes_is_the_only_inventory_name() {
        // `discovery.nodes` is a registered handler (the shared typed rows), not
        // a JSON request, and no second inventory name exists.
        assert!(
            decode_lmesh_tagged_request(
                &test_catalog()
                    .record_from_value("discovery.nodes", &serde_json::json!({}))
                    .unwrap()
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<crate::mesh_core::Request>(serde_json::json!({
                "method": "discovery.devices"
            }))
            .is_err()
        );
    }

    #[test]
    fn combined_catalog_marks_only_the_intended_surface_default_visible() {
        let catalog = public_tools_json();
        let visible = catalog
            .as_array()
            .unwrap()
            .iter()
            .filter(|tool| tool["x-ui-visibility"] == "default")
            .filter_map(|tool| tool["name"].as_str())
            .collect::<Vec<_>>();
        assert!(visible.contains(&"discovery.nodes"));
        assert!(visible.contains(&"discovery.active"));
        assert!(visible.contains(&"transport.set"));
        assert!(!visible.contains(&"wifi.raw.send"));
        assert!(!visible.contains(&"wifi.rawnan.status"));
        assert!(!visible.contains(&"lmesh.nodes"));
        assert!(!visible.contains(&"lmesh.neighbors"));
        let names = catalog
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect::<Vec<_>>();
        assert!(names.contains(&"probe.start"));
        assert!(names.contains(&"probe.handler"));
        assert!(names.contains(&"telemetry.nan_status"));
        assert!(names.contains(&"settings.get"));
        assert!(names.contains(&"settings.set"));
        assert!(names.contains(&"settings.list"));
        assert!(names.contains(&"radio.snapshot"));
        assert!(names.contains(&"radio.control"));
        assert!(!names.contains(&"lmesh.nodes"));
        assert!(!names.contains(&"lmesh.neighbors"));
        for retired in [
            "discovery.devices",
            "lmesh.announces",
            "lmesh.get_node",
            "lmesh.announce",
            "lmesh.status",
            "lmesh.links.list",
            "lmesh.ping",
            "wifi.rawnan.status",
            "wifi.raw.metrics",
            "wifi.raw.send",
            "wifi.raw.ping",
            "wifi.raw.check",
        ] {
            assert!(
                !names.contains(&retired),
                "retired method {retired} remains catalogued"
            );
        }
    }

    #[test]
    fn catalog_declares_the_safe_fleet_stream_matrix() {
        let catalog = public_tools_json();
        let selected = catalog
            .as_array()
            .unwrap()
            .iter()
            .filter(|tool| {
                tool.get("x-check-all")
                    .is_some_and(serde_json::Value::is_object)
            })
            .filter_map(|tool| tool["name"].as_str())
            .collect::<std::collections::BTreeSet<_>>();

        let expected = [
            "discovery.nodes",
            "probe.start",
            "radio.snapshot",
            "services",
            "settings.get",
            "settings.list",
            "status",
            "telemetry.bearers",
            "telemetry.memory",
            "telemetry.nan",
            "telemetry.nan_status",
            "telemetry.now",
            "telemetry.power",
            "telemetry.runtime",
            "telemetry.udp6",
            "telemetry.wifi_link",
            "wifi.scan",
        ]
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(selected, expected);
        let probe = catalog
            .as_array()
            .unwrap()
            .iter()
            .find(|tool| tool["name"] == "probe.start")
            .expect("probe must be catalogued for fleet checks");
        assert_eq!(
            probe["x-check-all"],
            serde_json::json!({"bytes": 65536, "packet_size": 1024, "parallel_streams": 1})
        );
        assert_eq!(
            probe["x-check-all-platforms"],
            serde_json::json!(["esp32", "host", "android"])
        );
        for tool in catalog.as_array().unwrap().iter().filter(|tool| {
            tool.get("x-check-all")
                .is_some_and(serde_json::Value::is_object)
        }) {
            assert!(
                tool.get("x-check-all-platforms")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|platforms| !platforms.is_empty()),
                "{} needs an explicit supported-platform list",
                tool["name"].as_str().unwrap_or("unnamed")
            );
        }
    }

    #[test]
    fn common_numeric_transport_set_decodes_for_local_or_directed_use() {
        let request = decode_lmesh_tagged_request(&mesh::tagged::TaggedRecord {
            component: mesh::tagged::NameOrTag::Tag(1),
            method: mesh::tagged::NameOrTag::Tag(4),
            id: Some(serde_json::json!(4)),
            env: [
                (mesh::tagged::NameOrTag::Tag(1), serde_json::json!(1)),
                (
                    mesh::tagged::NameOrTag::Tag(2),
                    serde_json::json!("mesh-test"),
                ),
                (mesh::tagged::NameOrTag::Tag(14), serde_json::json!(8)),
                (mesh::tagged::NameOrTag::Tag(15), serde_json::json!(1)),
                (
                    mesh::tagged::NameOrTag::Tag(17),
                    serde_json::json!("correct-horse-battery-staple"),
                ),
                (mesh::tagged::NameOrTag::Tag(24), serde_json::json!(true)),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        })
        .unwrap();
        assert!(matches!(
            request,
            crate::mesh_core::Request::TransportSet {
                kind: Some(crate::mesh_core::TransportKindRequest::Tag(1)),
                ssid,
                passphrase: Some(passphrase),
                nan_dw_interval: Some(8),
                now: Some(1),
                open: Some(crate::mesh_core::TransportFlagRequest::Boolean(true)),
                ..
            } if ssid == "mesh-test" && passphrase == "correct-horse-battery-staple"
        ));
    }

    #[test]
    fn retired_lmesh_ping_tag_is_rejected() {
        let error = decode_lmesh_tagged_request(&mesh::tagged::TaggedRecord {
            component: mesh::tagged::NameOrTag::Tag(4),
            method: mesh::tagged::NameOrTag::Tag(7),
            id: Some(serde_json::json!(4)),
            env: [
                (mesh::tagged::NameOrTag::Tag(1), serde_json::json!("rawnan")),
                (mesh::tagged::NameOrTag::Tag(2), serde_json::json!(250)),
                (
                    mesh::tagged::NameOrTag::Tag(3),
                    serde_json::json!("probe-4"),
                ),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        })
        .unwrap_err();
        assert!(error.to_string().contains("unsupported lmesh request"));
    }

    #[test]
    fn telemetry_is_a_typed_registered_method_not_a_json_request() {
        // `telemetry.nan` is answered by its typed handler (`register_telemetry`),
        // so the JSON-lines request adapter no longer knows it.
        let error = decode_lmesh_tagged_request(&mesh::tagged::TaggedRecord {
            component: mesh::tagged::NameOrTag::Tag(7),
            method: mesh::tagged::NameOrTag::Tag(3),
            id: Some(serde_json::json!(3)),
            ..Default::default()
        })
        .unwrap_err();
        // It is rejected rather than decoded into a request.
        assert!(!error.to_string().is_empty());
    }

    #[test]
    fn unreviewed_lmesh_method_cannot_enter_cbor_dispatch() {
        let error = decode_lmesh_tagged_request(&mesh::tagged::TaggedRecord {
            component: mesh::tagged::NameOrTag::Name("lmesh".to_owned()),
            method: mesh::tagged::NameOrTag::Name("neighbors".to_owned()),
            id: Some(serde_json::json!(3)),
            ..Default::default()
        })
        .unwrap_err();
        assert!(!error.to_string().is_empty());
    }

    #[test]
    fn directed_control_converts_flat_to_fval2_without_projecting_bytes() {
        use fval::wire::Encoder;
        let mut e = Encoder::to_vec();
        e.begin_tagged().unwrap();
        for (key, value) in [(1, 5), (2, 32), (3, 42)] {
            e.u64(key).unwrap();
            e.u64(value).unwrap();
        }
        e.u64(5).unwrap();
        let mut fields = Encoder::to_vec();
        fields.begin_tagged().unwrap();
        for (key, value) in [(1, &b"\0\xff"[..]), (2, &b"hex:abcd"[..])] {
            fields.u64(key).unwrap();
            fields.bytes(value).unwrap();
        }
        fields.end().unwrap();
        let fields = fields.finish_vec();
        e.encoded_value(&fields).unwrap();
        e.u64(8).unwrap();
        e.u64(350).unwrap();
        e.u64(9).unwrap();
        e.bytes(b"peer").unwrap();
        e.u64(10).unwrap();
        e.bytes(b"\xff\0").unwrap();
        e.end().unwrap();
        let flat = fval::flat::from_wire_value(&e.finish_vec()).unwrap();
        let (header, wire) = control_request(&flat).unwrap();
        assert!(header.env.is_empty());
        assert_eq!(header.to.unwrap(), "peer");
        let request = frpc::envelope::decode(&wire).unwrap();
        assert_eq!(request.to, None);
        assert_eq!(request.timeout, Some(350));
        assert_eq!(request.fields, Some(fields.as_slice()));
        assert_eq!(request.data, Some(&b"\xff\0"[..]));
        let mut reply = Encoder::to_vec();
        reply.begin_tagged().unwrap();
        reply.u64(3).unwrap();
        reply.u64(42).unwrap();
        reply.u64(6).unwrap();
        reply.encoded_value(&fields).unwrap();
        reply.end().unwrap();
        let reply = reply.finish_vec();
        assert!(flat_reply(&reply, 41).is_err());
        let flat = flat_reply(&reply, 42).unwrap();
        let mut back = Encoder::to_vec();
        fval::flat::Flat::from_bytes(&flat).unwrap().to_wire(&mut back).unwrap();
        assert_eq!(back.finish_vec(), reply);
    }

    #[test]
    fn local_wifi_method_uses_generated_numeric_tags() {
        use crate::mesh_core::api::WifiInterfaceChannelRequest;
        use frpc::envelope::{Name, Record};
        let fields = WifiInterfaceChannelRequest {
            iface: Some("wlan0".into()),
            channel: Some(6),
        }.encode_cbor();
        let mut record = Record {
            component: Some(Name::Tag(5)),
            method: Some(Name::Tag(32)),
            fields: Some(&fields),
            ..Default::default()
        };
        assert!(matches!(
            decode_linux_fields(&record).unwrap().unwrap(),
            crate::mesh_core::Request::WifiInterfaceChannel { channel: 6, iface: Some(iface) }
                if iface == "wlan0"
        ));
        record.fields = None;
        assert!(decode_linux_fields(&record).unwrap().is_err());
        record.method = Some(Name::Tag(999));
        assert!(decode_linux_fields(&record).is_none());
    }

    #[test]
    fn active_discovery_keeps_its_explicit_path_local() {
        let mut record = test_catalog()
            .record_from_value("discovery.active", &serde_json::json!({}))
            .unwrap();
        record.id = Some(serde_json::json!(1));
        record.to = Some(serde_json::json!("udp://[fe80::44]:3339"));
        assert!(record_keeps_to_as_local_argument(&record));
    }

    #[test]
    fn radio_tx_edge_encoder_converts_hex_input_to_bytes() {
        let catalog = public_tools_json();
        let tool = catalog
            .as_array()
            .unwrap()
            .iter()
            .find(|tool| tool["name"] == "radio.tx")
            .unwrap();
        assert_eq!(tool["inputSchema"]["properties"]["frame"]["type"], "string");
        assert_eq!(tool["inputSchema"]["properties"]["frame"]["format"], "hex");

        // Text-to-byte conversion belongs at the caller's edge.
        let mut record = test_catalog()
            .record_from_value(
                "radio.tx",
                &serde_json::json!({
                    "id": 43,
                    "to": "e9",
                    "frame": "hex:d000ffffffff00112233445566778899aabbccddeeff00112233445566",
                    "channel": 6,
                    "interface": 1,
                    "rate": 6,
                }),
            )
            .unwrap();
        record.to = None;
        let wire = test_catalog().encode_request(&record).unwrap();
        let request = dmesh_rawnan::raw_wifi::decode_raw_wifi_tx_record(
            frpc::envelope::decode(&wire).unwrap(),
        )
        .unwrap();
        assert_eq!(request.channel, 6);
        assert_eq!(request.frame[0], 0xd0);
    }

    #[tokio::test]
    async fn mux_tcp_and_uds_listeners_serve_registry_local_policy_and_duplex_probes() {
        use crate::rpc_router::ProbeStreamHandler;
        use quic_tools::{
            ProbeDirection, ProbeServiceRequest, encode_probe_handler_request, exchange,
            probe_duplex, probe_stream,
        };

        let registry = Arc::new(Registry::new());
        register_common_methods(&registry);
        registry.register_stream(methods::PROBE_HANDLER, ProbeStreamHandler);

        let components = Arc::new(mesh::ComponentDirectory::from_static(&[], ()));
        let mux_net_handler = Arc::new(
            RegistryStreamHandler::new(registry.clone())
                .with_header_rewrite(number_common_names_in_header),
        );
        let mux_local_fallback = Arc::new(
            RegistryStreamHandler::new(registry.clone())
                .with_header_rewrite(number_common_names_in_header),
        );

        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let tcp_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = tcp_listener.accept().await else {
                    break;
                };
                let _ = stream.set_nodelay(true);
                let h = mux_net_handler.clone();
                tokio::spawn(async move {
                    serve_mux_stream_connection(stream, h, quic_mux::TokioMuxConfig::default())
                        .await;
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let uds_path = tmp.path().join("mesh.mux.sock");
        let uds_listener = bind_mux_uds_listener(&uds_path).await.unwrap();
        // Refuses to clobber an active listener socket.
        assert!(bind_mux_uds_listener(&uds_path).await.is_err());
        let auth = Arc::new(mesh::auth::AuthConfig::default());
        let uds_task = tokio::spawn(serve_component_mux_uds_listener(
            uds_listener,
            components,
            mux_local_fallback,
            auth,
        ));

        let tcp_stream = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
        let _ = tcp_stream.set_nodelay(true);
        let (tcp_mux, _tcp_acc) =
            quic_mux::TokioMux::client(tcp_stream, quic_mux::TokioMuxConfig::default());

        let uds_stream = tokio::net::UnixStream::connect(&uds_path).await.unwrap();
        let (uds_mux, _uds_acc) =
            quic_mux::TokioMux::client(uds_stream, quic_mux::TokioMuxConfig::default());

        // 1. Text-named `mesh.initialize` rewritten at edge succeeds on both anon TCP and UDS.
        let init_req = mesh::cbor::encode_record(&mesh::tagged::TaggedRecord {
            component: mesh::tagged::NameOrTag::Name("mesh".to_owned()),
            method: mesh::tagged::NameOrTag::Name("initialize".to_owned()),
            id: Some(serde_json::json!(11)),
            ..Default::default()
        })
        .unwrap();
        for mux in [&tcp_mux, &uds_mux] {
            let mut s = mux.open_bidi().await.unwrap();
            let raw = exchange(&mut s, &[&init_req]).await.unwrap();
            let reply = mesh::cbor::decode_record(&raw).unwrap();
            assert_eq!(reply.id, Some(serde_json::json!(11)));
            assert!(reply.result.is_some());
        }

        #[derive(Clone, Copy)]
        struct LocalEchoHandler;
        impl Handler for LocalEchoHandler {
            fn call<'a>(&'a self, call: Call<'a>) -> Reply<'a> {
                Box::pin(async move {
                    let id = mesh::cbor::decode_record(call.data).ok()?.id?;
                    let v = mesh::cbor::decode_value_bytes(&[
                        fval::wire::op::MAP,
                        0x85,
                        b'l',
                        b'o',
                        b'c',
                        b'a',
                        b'l',
                        fval::wire::op::TRUE,
                        fval::wire::op::BREAK,
                    ])
                    .ok()?;
                    mesh::cbor::encode_record(&mesh::wire::response_ok(id, v)).ok()
                })
            }
        }
        #[derive(Clone, Copy)]
        struct PeerEchoHandler;
        impl Handler for PeerEchoHandler {
            fn call<'a>(&'a self, call: Call<'a>) -> Reply<'a> {
                Box::pin(async move {
                    let id = mesh::cbor::decode_record(call.data).ok()?.id?;
                    let peer = call.context.peer.as_ref();
                    let val = serde_json::json!({
                        "email": peer.and_then(|p| p.email.clone()),
                        "id": peer.and_then(|p| p.id.clone()),
                        "uid": peer.and_then(|p| p.uid),
                    });
                    mesh::cbor::encode_record(&mesh::wire::response_ok(id, val)).ok()
                })
            }
        }
        registry.register(Method::new(99, "test", 1, "local_echo"), LocalOnly(LocalEchoHandler));
        registry.register(Method::new(99, "test", 2, "auth_echo"), Authorized(PeerEchoHandler));

        // 2. `LocalOnly` (99.1) and `Authorized` (99.2, `trace.set_level` 2001.2) are declined
        //    on anon TCP (`local: false`, `anon`) and accepted on authenticated UDS.
        for (comp, meth, expect_unauth) in [(99u32, 1u32, false), (99u32, 2u32, true), (2001u32, 2u32, true)] {
            let req = mesh::cbor::encode_record(&mesh::tagged::TaggedRecord {
                component: mesh::tagged::NameOrTag::Tag(comp),
                method: mesh::tagged::NameOrTag::Tag(meth),
                id: Some(serde_json::json!(12)),
                ..Default::default()
            })
            .unwrap();
            let mut s = tcp_mux.open_bidi().await.unwrap();
            let raw = exchange(&mut s, &[&req]).await.unwrap();
            let reply = mesh::cbor::decode_record(&raw).unwrap();
            assert!(reply.error.is_some(), "expected error for {comp}.{meth}, got {reply:?}");
            if expect_unauth {
                let err_text = reply.error.unwrap().to_string();
                assert!(
                    err_text.contains("unauthorized"),
                    "expected unauthorized for {comp}.{meth}, got {err_text}"
                );
            }
        }
        {
            let local_req = mesh::cbor::encode_record(&mesh::tagged::TaggedRecord {
                component: mesh::tagged::NameOrTag::Tag(99),
                method: mesh::tagged::NameOrTag::Tag(1),
                id: Some(serde_json::json!(13)),
                ..Default::default()
            })
            .unwrap();
            let mut s = uds_mux.open_bidi().await.unwrap();
            let raw = exchange(&mut s, &[&local_req]).await.unwrap();
            let reply = mesh::cbor::decode_record(&raw).unwrap();
            assert!(reply.error.is_none(), "expected local UDS success, got {reply:?}");
            assert_eq!(reply.result, Some(serde_json::json!({ "local": true })));

            // Envelope key 12 (`from`) is accepted by frpc::envelope and ignored for non-delegate UDS callers.
            let spoofed_req = mesh::cbor::encode_record(&mesh::tagged::TaggedRecord {
                component: mesh::tagged::NameOrTag::Tag(99),
                method: mesh::tagged::NameOrTag::Tag(2),
                id: Some(serde_json::json!(14)),
                from: Some(mesh::auth::PeerIdentity::from_name("alice@example.com")),
                ..Default::default()
            })
            .unwrap();
            let mut s = uds_mux.open_bidi().await.unwrap();
            let raw = exchange(&mut s, &[&spoofed_req]).await.unwrap();
            let reply = mesh::cbor::decode_record(&raw).unwrap();
            assert!(reply.error.is_none(), "expected auth UDS success, got {reply:?}");
            let current_uid = unsafe { libc::getuid() };
            assert_eq!(
                reply.result,
                Some(serde_json::json!({
                    "email": serde_json::Value::Null,
                    "id": serde_json::Value::Null,
                    "uid": current_uid,
                }))
            );
        }

        // 3. Validated `probe` (`upload`, `download`, `both`) over both TCP and UDS `quic-mux`.
        for mux in [&tcp_mux, &uds_mux] {
            let mut up_req = ProbeServiceRequest::new(24_577, 1024);
            up_req.direction = ProbeDirection::Upload;
            up_req.verify = true;
            let mut hdr = [0u8; 160];
            let n = encode_probe_handler_request(up_req, 201, &mut hdr).unwrap();
            let mut s = mux.open_bidi().await.unwrap();
            let up_res = probe_stream(&mut s, &hdr[..n], up_req).await.unwrap();
            assert_eq!(up_res.bytes, 24_577);
            assert_eq!(up_res.callback_errors, [0; 6]);

            let mut down_req = ProbeServiceRequest::new(24_577, 1024);
            down_req.direction = ProbeDirection::Download;
            down_req.verify = true;
            let n = encode_probe_handler_request(down_req, 202, &mut hdr).unwrap();
            let mut s = mux.open_bidi().await.unwrap();
            let down_res = probe_stream(&mut s, &hdr[..n], down_req).await.unwrap();
            assert_eq!(down_res.bytes, 24_577);
            assert_eq!(down_res.callback_errors, [0; 6]);

            let mut both_req = ProbeServiceRequest::new(24_577, 1024);
            both_req.direction = ProbeDirection::Both;
            both_req.verify = true;
            let mut s_up = mux.open_bidi().await.unwrap();
            let mut s_down = mux.open_bidi().await.unwrap();
            let both_res = probe_duplex(&mut s_up, &mut s_down, both_req, 203)
                .await
                .unwrap();
            assert_eq!(both_res.bytes, 2 * 24_577);
            assert_eq!(both_res.callback_errors, [0; 6]);
        }

        tcp_mux.close();
        uds_mux.close();
        tcp_task.abort();
        uds_task.abort();
    }

    #[tokio::test]
    async fn passive_probe_component_stays_unloaded_at_boot_and_serves_named_and_numeric_mux_streams() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use quic_tools::{
            ProbeDirection, ProbeServiceRequest, exchange, probe_duplex, probe_stream,
        };

        struct StreamOnlyProbeComponent;

        #[async_trait::async_trait]
        impl mesh::ComponentHandler for StreamOnlyProbeComponent {
            async fn open_stream(
                &self,
                method: mesh::MethodCall<'_>,
                envelope: mesh::OwnedEnvelope,
                mut stream: mesh::FramedStream<Box<dyn mesh::MeshStream>>,
            ) -> Result<()> {
                anyhow::ensure!(method.name == "handler" || method.id == Some(2));
                let record = envelope.record().context("invalid probe envelope")?;
                let req_id = record.id.context("probe envelope missing id")?;
                quic_tools::serve_framed_probe_stream(req_id, record.fields, &mut stream)
                    .await
                    .context("probe stream failed")
            }
        }

        fn create_counted_probe(counter: &Arc<AtomicUsize>) -> Arc<dyn mesh::ComponentHandler> {
            counter.fetch_add(1, Ordering::SeqCst);
            Arc::new(StreamOnlyProbeComponent)
        }

        const TEST_COMPONENTS: &[mesh::StaticComponent<Arc<AtomicUsize>>] =
            &[mesh::StaticComponent {
                spec: &quic_tools::COMPONENT_PROBE,
                create: create_counted_probe,
            }];

        let instantiations = Arc::new(AtomicUsize::new(0));
        let components = Arc::new(mesh::ComponentDirectory::from_static(
            TEST_COMPONENTS,
            instantiations.clone(),
        ));
        assert_eq!(instantiations.load(Ordering::SeqCst), 0);
        assert!(!components.is_active("probe"));

        let comp_weak = Arc::downgrade(&components);
        let registry = Arc::new_cyclic(|this: &std::sync::Weak<Registry>| {
            let r = Registry::new();
            register_common_methods(&r);
            assert!(r.register(
                methods::SERVICES,
                ServicesHandler {
                    registry: this.clone(),
                    components: comp_weak,
                },
            ));
            r
        });

        let fallback = Arc::new(
            RegistryStreamHandler::new(registry)
                .with_header_rewrite(number_common_names_in_header),
        );

        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let c_accept = components.clone();
        let tcp_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = tcp_listener.accept().await else {
                    break;
                };
                let _ = stream.set_nodelay(true);
                let c = c_accept.clone();
                let f = fallback.clone();
                tokio::spawn(async move {
                    serve_component_mux_connection(
                        stream,
                        c,
                        f,
                        quic_mux::TokioMuxConfig::default(),
                    )
                    .await;
                });
            }
        });

        let tcp_stream = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
        let _ = tcp_stream.set_nodelay(true);
        let (mux, _acc) =
            quic_mux::TokioMux::client(tcp_stream, quic_mux::TokioMuxConfig::default());

        // 1. Querying `services` lists `[8, 1, "probe.start"]` and `[8, 2, "probe.handler"]`
        //    from passive `.rodata` metadata WITHOUT instantiating `StreamOnlyProbeComponent`!
        let services_req = mesh::cbor::encode_record(&mesh::tagged::TaggedRecord {
            component: mesh::tagged::NameOrTag::Tag(methods::SERVICES.component as u32),
            method: mesh::tagged::NameOrTag::Tag(methods::SERVICES.method as u32),
            id: Some(serde_json::json!(41)),
            ..Default::default()
        })
        .unwrap();
        let mut s_srv = mux.open_bidi().await.unwrap();
        let raw_srv = exchange(&mut s_srv, &[&services_req]).await.unwrap();
        let srv_reply = mesh::cbor::decode_record(&raw_srv).unwrap();
        let srv_rows = srv_reply.result.unwrap();
        let rows = srv_rows.as_array().unwrap();
        assert!(rows.contains(&serde_json::json!([8, 1, "probe.start"])));
        assert!(rows.contains(&serde_json::json!([8, 2, "probe.handler"])));
        assert_eq!(instantiations.load(Ordering::SeqCst), 0);
        assert!(!components.is_active("probe"));

        // 2. Named `probe.handler` with numeric FVal2 envelope keys activates the component.
        let mut up_req = ProbeServiceRequest::new(12_288, 1024);
        up_req.direction = ProbeDirection::Upload;
        up_req.verify = true;
        let mut named_hdr = [0u8; 256];
        let mut enc = fval::wire::Encoder::from_slice(&mut named_hdr);
        enc.begin_tagged().unwrap();
        enc.uint(1).unwrap();
        enc.bytes(b"probe").unwrap();
        enc.uint(2).unwrap();
        enc.bytes(b"handler").unwrap();
        enc.uint(3).unwrap();
        enc.uint(301).unwrap();
        enc.uint(5).unwrap();
        enc.begin_map().unwrap();
        enc.bytes(b"bytes").unwrap();
        enc.uint(12_288).unwrap();
        enc.bytes(b"packet_size").unwrap();
        enc.uint(1024).unwrap();
        enc.bytes(b"direction").unwrap();
        enc.bytes(b"upload").unwrap();
        enc.bytes(b"verify").unwrap();
        enc.bool(true).unwrap();
        enc.end().unwrap();
        enc.end().unwrap();
        let hdr_len = enc.len();

        let mut s_up = mux.open_bidi().await.unwrap();
        let up_res = probe_stream(&mut s_up, &named_hdr[..hdr_len], up_req)
            .await
            .unwrap();
        assert_eq!(up_res.bytes, 12_288);
        assert_eq!(up_res.callback_errors, [0; 6]);
        assert_eq!(instantiations.load(Ordering::SeqCst), 1);
        assert!(components.is_active("probe"));

        // 3. Numeric `probe.handler` (8.2) duplex probe reuses the active instance.
        let mut both_req = ProbeServiceRequest::new(16_384, 1024);
        both_req.direction = ProbeDirection::Both;
        both_req.verify = true;
        let mut d_up = mux.open_bidi().await.unwrap();
        let mut d_down = mux.open_bidi().await.unwrap();
        let both_res = probe_duplex(&mut d_up, &mut d_down, both_req, 302)
            .await
            .unwrap();
        assert_eq!(both_res.bytes, 2 * 16_384);
        assert_eq!(both_res.callback_errors, [0; 6]);
        assert_eq!(instantiations.load(Ordering::SeqCst), 1);

        // 4. Idle eviction reclaims the active instance once streams close.
        tokio::task::yield_now().await;
        assert_eq!(components.evict_idle(Duration::ZERO), 1);
        assert!(!components.is_active("probe"));

        mux.close();
        tcp_task.abort();
    }

    #[tokio::test]
    async fn cbor_handler_answers_unary_discovery_nodes_on_control_socket() {
        use mesh::wire::TaggedRecordHandler as _;
        let discovery = Arc::new(LocalDiscovery::new(None).await.unwrap());
        let service = Arc::new(LmeshService::new(discovery));
        let handler = LmeshCborHandler::new(service, true, |_| {});

        for (component, method) in [
            (
                mesh::tagged::NameOrTag::Tag(6),
                mesh::tagged::NameOrTag::Tag(9),
            ),
            (
                mesh::tagged::NameOrTag::Name("discovery".to_owned()),
                mesh::tagged::NameOrTag::Name("nodes".to_owned()),
            ),
        ] {
            let reply = handler
                .handle_record(mesh::tagged::TaggedRecord {
                    component,
                    method,
                    id: Some(serde_json::json!(77)),
                    ..Default::default()
                })
                .await
                .unwrap()
                .expect("unary discovery.nodes reply");
            assert!(reply.error.is_none(), "unexpected error: {reply:?}");
            let devices = reply
                .result
                .as_ref()
                .and_then(|v| v.get("devices"))
                .and_then(serde_json::Value::as_array);
            assert!(devices.is_some(), "expected devices array in {reply:?}");
        }
    }

    #[tokio::test]
    async fn udp_quic_listener_resets_same_source_port_across_cli_sessions() {
        let components = Arc::new(mesh::ComponentDirectory::from_static(&[], ()));
        let registry = Arc::new(Registry::new());
        register_common_methods(&registry);
        let fallback = Arc::new(
            RegistryStreamHandler::new(registry).with_header_rewrite(number_common_names_in_header),
        );

        let server_link = bind_udp_quic_listener(0).await.unwrap();
        let server_addr = server_link.local_addr().unwrap();
        let server_task = tokio::spawn(serve_udp_quic_listener(server_link, components, fallback));

        // Reuse the exact same client source UDP port across two independent sessions,
        // mirroring `dmesh-cli`'s fixed source port 3338.
        let probe_bind = std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0));
        let std_sock = std::net::UdpSocket::bind(probe_bind).unwrap();
        let client_addr = std_sock.local_addr().unwrap();
        drop(std_sock);

        let peer_target = if server_addr.is_ipv6() {
            std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, server_addr.port()))
        } else {
            std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, server_addr.port()))
        };

        for attempt in 0..2u64 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            let sock = tokio::net::UdpSocket::bind(client_addr).await.unwrap();
            let udp_link = quic_link::TokioUdpLink::from_std(sock.into_std().unwrap()).unwrap();
            let cid = quic_link::ConnectionId::new(1).unwrap();
            let (tx, rx, driver_task) = quic_link::spawn_udp_packet_link(udp_link, peer_target, cid);
            let (mux, _acc) =
                quic_mux::TokioMux::spawn(true, quic_mux::TokioMuxConfig::default());
            mux.add_packet_link(tx, rx, quic_base::DEFAULT_MAX_PAYLOAD, 10);

            let req = mesh::cbor::encode_record(&mesh::tagged::TaggedRecord {
                component: mesh::tagged::NameOrTag::Name("mesh".to_owned()),
                method: mesh::tagged::NameOrTag::Name("initialize".to_owned()),
                id: Some(serde_json::json!(10 + attempt)),
                ..Default::default()
            })
            .unwrap();
            let mut s = mux.open_bidi().await.unwrap();
            let raw = quic_tools::exchange(&mut s, &[&req]).await.unwrap();
            let reply = mesh::cbor::decode_record(&raw).unwrap();
            assert_eq!(reply.id, Some(serde_json::json!(10 + attempt)));
            assert!(reply.result.is_some());

            mux.close();
            driver_task.abort();
        }

        server_task.abort();
    }

    #[tokio::test]
    async fn seqpacket_and_registry_enforce_auth_and_delegation() {
        #[derive(Clone, Copy)]
        struct PeerEcho;
        impl Handler for PeerEcho {
            fn call<'a>(&'a self, call: Call<'a>) -> Reply<'a> {
                Box::pin(async move {
                    let id = mesh::cbor::decode_record(call.data).ok()?.id?;
                    let peer = call.context.peer.as_ref();
                    let val = serde_json::json!({
                        "email": peer.and_then(|p| p.email.clone()),
                        "id": peer.and_then(|p| p.id.clone()),
                        "uid": peer.and_then(|p| p.uid),
                    });
                    mesh::cbor::encode_record(&mesh::wire::response_ok(id, val)).ok()
                })
            }
        }

        let current_uid = unsafe { libc::getuid() };
        let discovery = Arc::new(LocalDiscovery::new(None).await.unwrap());
        let service = Arc::new(LmeshService::new(discovery));
        let handler = LmeshCborHandler::new(service, true, |registry| {
            registry.register(Method::new(99, "test", 2, "auth_echo"), Authorized(PeerEcho));
        });

        async fn call_seq(
            handler: LmeshCborHandler,
            auth: Arc<mesh::auth::AuthConfig>,
            peer_uid: u32,
            current_uid: u32,
            record: mesh::tagged::TaggedRecord,
        ) -> mesh::tagged::TaggedRecord {
            let tmp = tempfile::tempdir().unwrap();
            let sock = tmp.path().join("mesh.sock.fval");
            let listener = mesh::seqpacket::UnixSeqpacketListener::bind(&sock).unwrap();
            let srv = tokio::spawn(async move {
                let s = listener.accept().await.unwrap();
                handle_seqpacket_connection(s, handler, peer_uid, current_uid, auth).await.unwrap();
            });
            let client = mesh::seqpacket::UnixSeqpacket::connect(&sock).await.unwrap();
            client.send_cbor_record(&record, &[]).await.unwrap();
            let (reply, _) = client.recv_cbor_record().await.unwrap().unwrap();
            drop(client);
            srv.await.unwrap();
            reply
        }

        let auth_echo_req = |id: u64, from: Option<mesh::auth::PeerIdentity>| {
            mesh::tagged::TaggedRecord {
                component: mesh::tagged::NameOrTag::Tag(99),
                method: mesh::tagged::NameOrTag::Tag(2),
                id: Some(serde_json::json!(id)),
                from,
                ..Default::default()
            }
        };

        // (a) Direct UDS peer ignores spoofed `from` and succeeds on Authorized.
        let reply = call_seq(
            handler.clone(),
            Arc::new(mesh::auth::AuthConfig::default()),
            current_uid,
            current_uid,
            auth_echo_req(1, Some(mesh::auth::PeerIdentity::from_name("root@example.com"))),
        )
        .await;
        assert!(reply.error.is_none(), "{reply:?}");
        assert_eq!(
            reply.result,
            Some(serde_json::json!({"email": null, "id": null, "uid": current_uid}))
        );

        // (b) Explicit delegate with `*.example.com`: valid succeeds w/ uid cleared, bad/missing rejected.
        let scoped_auth = Arc::new(mesh::auth::AuthConfig {
            peers: vec![mesh::auth::PeerConfig {
                uid: Some(current_uid),
                delegate: Some("*.example.com".to_owned()),
                ..Default::default()
            }],
            ..Default::default()
        });
        let ok_from = mesh::auth::PeerIdentity {
            email: Some("alice@sub.example.com".to_owned()),
            uid: Some(0),
            ..Default::default()
        };
        let reply = call_seq(
            handler.clone(),
            scoped_auth.clone(),
            current_uid,
            current_uid,
            auth_echo_req(2, Some(ok_from)),
        )
        .await;
        assert!(reply.error.is_none(), "{reply:?}");
        assert_eq!(
            reply.result,
            Some(serde_json::json!({
                "email": "alice@sub.example.com",
                "id": null,
                "uid": null,
            }))
        );
        let bad = call_seq(
            handler.clone(),
            scoped_auth.clone(),
            current_uid,
            current_uid,
            auth_echo_req(3, Some(mesh::auth::PeerIdentity::from_name("bob@evil.org"))),
        )
        .await;
        assert!(bad.error.is_some(), "{bad:?}");
        let missing = call_seq(handler.clone(), scoped_auth, current_uid, current_uid, auth_echo_req(4, None)).await;
        assert!(missing.error.is_some(), "{missing:?}");

        // (c) Wildcard delegate forwarding `anon`: public succeeds; Authorized & forward_record fail.
        let wildcard_auth = Arc::new(mesh::auth::AuthConfig {
            peers: vec![mesh::auth::PeerConfig {
                uid: Some(current_uid),
                delegate: Some("*".to_owned()),
                ..Default::default()
            }],
            ..Default::default()
        });
        let init_anon = call_seq(
            handler.clone(),
            wildcard_auth.clone(),
            current_uid,
            current_uid,
            mesh::tagged::TaggedRecord {
                component: mesh::tagged::NameOrTag::Name("mesh".to_owned()),
                method: mesh::tagged::NameOrTag::Name("initialize".to_owned()),
                id: Some(serde_json::json!(5)),
                from: Some(mesh::auth::PeerIdentity::anon()),
                ..Default::default()
            },
        )
        .await;
        assert!(init_anon.error.is_none(), "{init_anon:?}");
        assert!(init_anon.result.is_some());

        let auth_anon = call_seq(
            handler.clone(),
            wildcard_auth.clone(),
            current_uid,
            current_uid,
            auth_echo_req(6, Some(mesh::auth::PeerIdentity::anon())),
        )
        .await;
        assert!(auth_anon.error.as_ref().unwrap().to_string().contains("unauthorized"));

        let trace_anon = call_seq(
            handler.clone(),
            wildcard_auth.clone(),
            current_uid,
            current_uid,
            mesh::tagged::TaggedRecord {
                component: mesh::tagged::NameOrTag::Tag(2001),
                method: mesh::tagged::NameOrTag::Tag(2),
                id: Some(serde_json::json!(7)),
                from: Some(mesh::auth::PeerIdentity::anon()),
                ..Default::default()
            },
        )
        .await;
        assert!(trace_anon.error.as_ref().unwrap().to_string().contains("unauthorized"));

        let fwd_anon = call_seq(
            handler.clone(),
            wildcard_auth,
            current_uid,
            current_uid,
            mesh::tagged::TaggedRecord {
                component: mesh::tagged::NameOrTag::Name("mesh".to_owned()),
                method: mesh::tagged::NameOrTag::Name("initialize".to_owned()),
                id: Some(serde_json::json!(8)),
                to: Some(serde_json::json!("peer-1")),
                from: Some(mesh::auth::PeerIdentity::anon()),
                ..Default::default()
            },
        )
        .await;
        assert!(fwd_anon.error.as_ref().unwrap().to_string().contains("unauthorized"));

        // (d) Direct `CallContext::anon()` on `Registry`: public succeeds, Authorized fails.
        let init_wire = mesh::cbor::encode_record(&mesh::tagged::TaggedRecord {
            component: mesh::tagged::NameOrTag::Tag(2000),
            method: mesh::tagged::NameOrTag::Tag(1),
            id: Some(serde_json::json!(9)),
            ..Default::default()
        })
        .unwrap();
        let ok = handler
            .registry
            .dispatch(&init_wire, true, CallContext::anon())
            .await
            .unwrap();
        assert!(mesh::cbor::decode_record(&ok).unwrap().result.is_some());

        let auth_wire = mesh::cbor::encode_record(&auth_echo_req(10, None)).unwrap();
        let denied = handler
            .registry
            .dispatch(&auth_wire, true, CallContext::anon())
            .await
            .unwrap();
        assert!(
            mesh::cbor::decode_record(&denied)
                .unwrap()
                .error
                .unwrap()
                .to_string()
                .contains("unauthorized")
        );
    }
}
