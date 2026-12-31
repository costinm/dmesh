use frpc::envelope as tagged;
use quic_base::{
    AEAD_TAG_LEN, AssociationEgress, CryptoProvider, CryptoRole, DEFAULT_HEADROOM, FLAG_PROTECTED,
    PUBLIC_KEY_COMPRESSED_LEN, PacketPool, PoolPacket, StreamPriority, TxPacketMeta, LazyPacket,
    LazyPool,
};
use quic_link::{
    AssocConfig, AssocCryptoConfig, ConnectionId, HandshakeMode, InitialHeader, LinkId,
    LinkProfile, LinkTxOutcome, QuicLinkAssoc, STATELESS_RESET_MIN_PACKET_LEN, ShortHeader,
    StatelessResetKey, StatelessResetToken, TransportParameters, is_initial_packet,
};
use quic_mux::{MuxStream, TokioMux, TokioMuxConfig};
use quic_relay::xip::{
    ERR_ARG, QuicClass, QuicKind, RelayHop, RelayRoute, XipRelayTable, cid_encode, classify,
    short_rewrite_packet,
};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

const UNIFIED_BEARER_MTU: usize = 1200;
const PACKET: usize = UNIFIED_BEARER_MTU;
const USB_MTU: usize = UNIFIED_BEARER_MTU;
const BLE_MTU: usize = UNIFIED_BEARER_MTU;
const UDP_MTU: usize = UNIFIED_BEARER_MTU;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const CHANNEL_CAPACITY: usize = 128;
const RELAY_OWNER_HOST: usize = 1;
const IDLE_RESET_REINJECT_MIN_QUIET_MS: u64 = 20;

pub const LINK_UDP: LinkId = LinkId(1);
pub const LINK_USB: LinkId = LinkId(2);
pub const LINK_BLE: LinkId = LinkId(3);
pub const LINK_NOW: LinkId = LinkId(4);

/// Map a bearer name (`udp`, `usb`/`uart`/`ppp`/`serial`, `ble`, `now`/`espnow`) to its distinct [`LinkId`].
pub fn bearer_link_id(bearer: &str) -> LinkId {
    match bearer {
        "udp" => LINK_UDP,
        "usb" | "uart" | "ppp" | "serial" => LINK_USB,
        "ble" => LINK_BLE,
        "now" | "espnow" => LINK_NOW,
        other => {
            let mut h = 5u16;
            for b in other.as_bytes() {
                h = h.wrapping_mul(31).wrapping_add(u16::from(*b));
            }
            LinkId(h.max(5))
        }
    }
}

/// Inverse mapping from canonical bearer [`LinkId`] value to bearer name.
pub fn link_id_bearer(link_id: u32) -> Option<&'static str> {
    match link_id {
        1 => Some("udp"),
        2 => Some("usb"),
        3 => Some("ble"),
        4 => Some("now"),
        _ => None,
    }
}

fn bearer_tier_mtu_cost(bearer: &str) -> (u8, usize, u16) {
    match bearer {
        "udp" => (1, UDP_MTU, 10),
        "usb" | "uart" | "ppp" | "serial" => (2, USB_MTU, 20),
        "ble" => (2, BLE_MTU, 30),
        "now" | "espnow" => (2, PACKET, 25),
        _ => (2, PACKET, 20),
    }
}

fn default_bearer_encryption(bearer: &str) -> bool {
    !matches!(bearer, "usb" | "uart" | "ppp" | "serial")
}

fn link_profile_for_bearer(
    bearer: &str,
    peer_cid: ConnectionId,
    encrypt_override: Option<bool>,
) -> LinkProfile {
    let (tier, mtu, _) = bearer_tier_mtu_cost(bearer);
    let mut profile = LinkProfile::udp_datagram(tier, mtu, peer_cid);
    profile.encrypt = encrypt_override.unwrap_or_else(|| default_bearer_encryption(bearer));
    if let quic_link::CongestionMode::NewRenoPaced {
        initial_window_bytes,
        ..
    } = profile.congestion_mode
    {
        profile.congestion_mode = quic_link::CongestionMode::NewRenoPaced {
            initial_window_bytes: initial_window_bytes.max(64 * 1024),
            pacing: quic_link::PacingConfig::disabled(profile.mtu),
        };
    }
    profile
}

/// Endpoint Connection ID configuration for a [`QuicLinkAssoc`] peer session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerEndpointCids {
    pub local_cid: Option<ConnectionId>,
    pub peer_cid: ConnectionId,
}

impl Default for PeerEndpointCids {
    fn default() -> Self {
        Self {
            local_cid: None,
            peer_cid: ConnectionId::new(1).expect("valid connection id"),
        }
    }
}

impl PeerEndpointCids {
    pub fn new(local_cid: u64, peer_cid: u64) -> Option<Self> {
        Some(Self {
            local_cid: Some(ConnectionId::new(local_cid)?),
            peer_cid: ConnectionId::new(peer_cid)?,
        })
    }
}

fn encode_hop_addr(addr: SocketAddr) -> ([u8; 24], u8) {
    let mut out = [0u8; 24];
    match addr {
        SocketAddr::V4(v4) => {
            out[..16].copy_from_slice(&v4.ip().to_ipv6_mapped().octets());
            out[16..18].copy_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out[..16].copy_from_slice(&v6.ip().octets());
            out[16..18].copy_from_slice(&v6.port().to_be_bytes());
            out[18..22].copy_from_slice(&v6.scope_id().to_be_bytes());
        }
    }
    (out, 22)
}

fn decode_hop_addr(bytes: &[u8]) -> Option<SocketAddr> {
    if bytes.len() < 22 {
        return None;
    }
    let ip_octets: [u8; 16] = bytes[..16].try_into().ok()?;
    let port = u16::from_be_bytes([bytes[16], bytes[17]]);
    if port == 0 {
        return None;
    }
    let scope_id = u32::from_be_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]);
    let v6 = Ipv6Addr::from(ip_octets);
    if let Some(v4) = v6.to_ipv4_mapped() {
        Some(SocketAddr::V4(SocketAddrV4::new(v4, port)))
    } else {
        Some(SocketAddr::V6(SocketAddrV6::new(v6, port, 0, scope_id)))
    }
}

pub trait BearerEgress: Send + Sync {
    fn send_packet(&self, bearer: &str, packet: &[u8]);
}

#[derive(Default)]
struct ConnectionStatus {
    open: bool,
    complete: bool,
    error: Option<String>,
    rx_packets: u64,
    tx_packets: u64,
    last_response: Vec<u8>,
}

impl ConnectionStatus {
    fn json(&self) -> Value {
        json!({
            "open": self.open,
            "complete": self.complete,
            "error": self.error,
            "rx_packets": self.rx_packets,
            "tx_packets": self.tx_packets,
            "retransmits": 0,
            "last_response_hex": hex(&self.last_response),
        })
    }
}

#[derive(Default)]
struct BearerMetrics {
    enabled: bool,
    tx_submitted: u64,
    tx_accepted: u64,
    tx_failed: u64,
    tx_busy: u64,
    rx_packets: u64,
    rx_dropped: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PeerKey {
    bearer: String,
    peer: String,
}

struct PeerStats {
    id: u64,
    bearer: String,
    peer: String,
    received_packets: AtomicU64,
    sent_packets: AtomicU64,
    retransmitted_packets: AtomicU64,
    loss_events: AtomicU64,
    submission_failures: AtomicU64,
}

impl PeerStats {
    fn new(id: u64, bearer: &str, peer: &str) -> Arc<Self> {
        Arc::new(Self {
            id,
            bearer: bearer.to_owned(),
            peer: peer.to_owned(),
            received_packets: AtomicU64::new(0),
            sent_packets: AtomicU64::new(0),
            retransmitted_packets: AtomicU64::new(0),
            loss_events: AtomicU64::new(0),
            submission_failures: AtomicU64::new(0),
        })
    }

    fn to_quic_association(&self) -> crate::android_api::QuicAssociation {
        crate::android_api::QuicAssociation {
            association: Some(self.id),
            bearer: Some(self.bearer.clone()),
            peer: Some(self.peer.clone()),
            received_packets: Some(self.received_packets.load(Ordering::Relaxed)),
            sent_packets: Some(self.sent_packets.load(Ordering::Relaxed)),
            retransmitted_packets: Some(self.retransmitted_packets.load(Ordering::Relaxed)),
            loss_events: Some(self.loss_events.load(Ordering::Relaxed)),
            submission_failures: Some(self.submission_failures.load(Ordering::Relaxed)),
            bytes_in_flight: Some(0),
            peer_max_data: Some(0),
            peer_sent_data: Some(0),
            largest_acked_by_peer: None,
            ..Default::default()
        }
    }
}

enum SessionControl {
    AddBearer {
        link_id: LinkId,
        bearer: String,
        profile: LinkProfile,
        udp_target: Option<(Arc<tokio::net::UdpSocket>, SocketAddr)>,
    },
    SetLinkDown {
        link_id: LinkId,
    },
    SetLinkEncryption {
        link_id: LinkId,
        encrypt: bool,
    },
}

#[derive(Clone)]
struct BearerLinkTarget {
    bearer: String,
    udp_target: Option<(Arc<tokio::net::UdpSocket>, SocketAddr)>,
}

struct PeerSession {
    mux: TokioMux,
    inbound_tx: mpsc::Sender<(LinkId, Vec<u8>)>,
    control_tx: mpsc::UnboundedSender<SessionControl>,
    driver_task: JoinHandle<()>,
    accept_task: Option<JoinHandle<()>>,
    stats: Arc<PeerStats>,
    is_client: bool,
    active_streams: Arc<AtomicUsize>,
    handled_streams: Arc<AtomicU64>,
    last_finished_ms: Arc<AtomicU64>,
    first_pkt: Vec<u8>,
    started: Instant,
    local_cid: Option<ConnectionId>,
    peer_vip6: Arc<Mutex<Option<[u8; 16]>>>,
    peer_reset_token: Arc<Mutex<Option<StatelessResetToken>>>,
    handshake_complete: Arc<AtomicBool>,
}

impl PeerSession {
    fn is_alive(&self) -> bool {
        !self.inbound_tx.is_closed() && !self.driver_task.is_finished()
    }

    fn should_reset_on_packet(&self, data: &[u8]) -> bool {
        if !self.is_alive() {
            return true;
        }
        if self.is_client {
            return false;
        }
        if self.active_streams.load(Ordering::Acquire) > 0
            || self.handled_streams.load(Ordering::Acquire) == 0
        {
            return false;
        }
        let Ok((hdr, hdr_len)) = ShortHeader::decode_with_expected(data, 1) else {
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
        now_ms.saturating_sub(last_done) >= IDLE_RESET_REINJECT_MIN_QUIET_MS
    }

    fn shutdown(self) {
        self.mux.close();
        if let Some(accept_task) = self.accept_task {
            accept_task.abort();
        }
        self.driver_task.abort();
    }
}

#[derive(Clone)]
struct SessionDispatchCtx {
    peers: Arc<Mutex<HashMap<PeerKey, PeerSession>>>,
    peer_aliases: Arc<Mutex<HashMap<PeerKey, PeerKey>>>,
    dcid_sessions: Arc<Mutex<HashMap<ConnectionId, PeerKey>>>,
    initial_sessions: Arc<Mutex<HashMap<(String, String, u64), PeerKey>>>,
    bearer_metrics: Arc<Mutex<HashMap<String, BearerMetrics>>>,
    state: Arc<Mutex<HashMap<String, ConnectionStatus>>>,
    usb_outbound: Arc<Mutex<VecDeque<Vec<u8>>>>,
    ble_outbound: Arc<Mutex<VecDeque<Vec<u8>>>>,
    egress: Arc<dyn BearerEgress>,
    server_router: Arc<Mutex<Option<Arc<crate::android_api::AndroidRouter>>>>,
    server_cids: Arc<Mutex<PeerEndpointCids>>,
    local_public_key: Arc<Mutex<Option<[u8; PUBLIC_KEY_COMPRESSED_LEN]>>>,
    node_secret: Arc<Mutex<Option<[u8; 32]>>>,
    default_send_api_key: Arc<Mutex<Option<[u8; 32]>>>,
    bearer_encryption: Arc<Mutex<HashMap<String, bool>>>,
    stateless_reset_key: Arc<Mutex<Option<StatelessResetKey>>>,
    next_local_cid: Arc<AtomicU64>,
    next_assoc_id: Arc<AtomicU64>,
    stateless_resets_sent: Arc<AtomicU64>,
    stateless_resets_received: Arc<AtomicU64>,
    runtime: tokio::runtime::Handle,
}

fn alloc_local_cid(counter: &AtomicU64) -> ConnectionId {
    loop {
        let raw = counter.fetch_add(1, Ordering::Relaxed);
        let candidate = (raw % (ConnectionId::MAX_VALUE - 2)) + 2;
        if let Some(cid) = ConnectionId::new(candidate) {
            return cid;
        }
    }
}

fn random_bytes_32(counter: &AtomicU64) -> [u8; 32] {
    use std::io::Read;
    let mut out = [0u8; 32];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom")
        && f.read_exact(&mut out).is_ok()
    {
        return out;
    }
    let seq = counter.fetch_add(1, Ordering::Relaxed);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    for (idx, b) in out.iter_mut().enumerate() {
        *b = ((seq.wrapping_add(idx as u64) ^ (now as u64).rotate_left((idx % 23) as u32)) & 0xff)
            as u8;
    }
    out
}

fn build_local_transport_params(
    local_cid: ConnectionId,
    public_key: Option<[u8; PUBLIC_KEY_COMPRESSED_LEN]>,
    reset_key: Option<StatelessResetKey>,
) -> TransportParameters {
    TransportParameters {
        initial_scid: Some(local_cid),
        max_udp_payload_size: Some(1200),
        initial_max_data: Some(1024 * 1024),
        initial_max_stream_data_bidi_local: Some(256 * 1024),
        initial_max_stream_data_bidi_remote: Some(256 * 1024),
        initial_max_streams_bidi: Some(128),
        initial_max_streams_uni: Some(128),
        public_key,
        stateless_reset_token: reset_key.map(|k| *k.token_for(local_cid).as_bytes()),
        ..Default::default()
    }
}

fn cleanup_session_indexes(ctx: &SessionDispatchCtx, key: &PeerKey) {
    if let Ok(mut aliases) = ctx.peer_aliases.lock() {
        aliases.retain(|_, target| target != key);
    }
    if let Ok(mut dcids) = ctx.dcid_sessions.lock() {
        dcids.retain(|_, target| target != key);
    }
    if let Ok(mut inits) = ctx.initial_sessions.lock() {
        inits.retain(|_, target| target != key);
    }
}

fn lookup_live_session(
    ctx: &SessionDispatchCtx,
    key: &PeerKey,
) -> Option<(mpsc::Sender<(LinkId, Vec<u8>)>, Arc<PeerStats>)> {
    let mut map = ctx.peers.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(session) = map.get(key) {
        if session.is_alive() {
            return Some((session.inbound_tx.clone(), session.stats.clone()));
        }
        if let Some(dead) = map.remove(key) {
            drop(map);
            cleanup_session_indexes(ctx, key);
            dead.shutdown();
            return None;
        }
    }
    None
}

fn dispatch_inbound_packet(
    ctx: &SessionDispatchCtx,
    relay_ctx: &RelayForwardCtx,
    bearer: &str,
    peer_str: &str,
    udp_from: Option<(Arc<tokio::net::UdpSocket>, SocketAddr)>,
    data: Vec<u8>,
    now_us: u64,
) -> bool {
    if let Some(forwarded) = try_relay_forward(relay_ctx, &data, now_us) {
        return forwarded;
    }

    // Check RFC 9000 §10.3 Stateless Reset before Initial/ShortHeader (Fixed Bit `0x40` set, `0x80` clear).
    if data.len() >= STATELESS_RESET_MIN_PACKET_LEN && (data[0] & 0xc0) == 0x40 {
        let matched_key = {
            let map = ctx.peers.lock().unwrap_or_else(|e| e.into_inner());
            map.iter()
                .find(|(_, s)| {
                    s.peer_reset_token
                        .lock()
                        .ok()
                        .and_then(|t| *t)
                        .is_some_and(|tok| tok.matches_packet(&data))
                })
                .map(|(k, _)| k.clone())
        };
        if let Some(key) = matched_key {
            let removed = ctx
                .peers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
            cleanup_session_indexes(ctx, &key);
            if let Some(dead) = removed {
                dead.shutdown();
            }
            ctx.stateless_resets_received.fetch_add(1, Ordering::Relaxed);
            return true;
        }
    }

    let link_id = bearer_link_id(bearer);

    if is_initial_packet(&data) {
        let Ok((init_hdr, _)) = InitialHeader::decode(&data) else {
            return false;
        };
        // 1. Route to existing session by `dcid` (handles Server Initial returning to Client,
        //    or retransmitted Client Initial carrying `server_cid`).
        if let Some(dcid) = init_hdr.dcid {
            let existing_key = ctx
                .dcid_sessions
                .lock()
                .ok()
                .and_then(|m| m.get(&dcid).cloned());
            if let Some(key) = existing_key {
                if let Some((tx, stats)) = lookup_live_session(ctx, &key) {
                    stats.received_packets.fetch_add(1, Ordering::Relaxed);
                    if tx.try_send((link_id, data)).is_err() {
                        if let Ok(mut m) = ctx.bearer_metrics.lock() {
                            m.entry(bearer.to_owned()).or_default().rx_dropped += 1;
                        }
                        return false;
                    }
                    return true;
                }
            }
        }

        // 2. Deduplicate retransmitted Client Initials before client learned `server_cid`.
        let scid_val = init_hdr.scid.map_or(0, ConnectionId::value);
        let init_lookup = (bearer.to_owned(), peer_str.to_owned(), scid_val);
        if scid_val != 0 {
            let existing_key = ctx
                .initial_sessions
                .lock()
                .ok()
                .and_then(|m| m.get(&init_lookup).cloned());
            if let Some(key) = existing_key {
                if let Some((tx, stats)) = lookup_live_session(ctx, &key) {
                    stats.received_packets.fetch_add(1, Ordering::Relaxed);
                    if tx.try_send((link_id, data)).is_err() {
                        if let Ok(mut m) = ctx.bearer_metrics.lock() {
                            m.entry(bearer.to_owned()).or_default().rx_dropped += 1;
                        }
                        return false;
                    }
                    return true;
                }
            }
        }

        // 3. Fresh Client Initial: allocate unique dynamic `server_cid` and spawn Server session.
        let server_cid = alloc_local_cid(&ctx.next_local_cid);
        let peer_cid = init_hdr
            .scid
            .unwrap_or_else(|| ConnectionId::new(1).expect("valid cid"));
        let local_pub = ctx.local_public_key.lock().ok().and_then(|v| *v);
        let node_secret = ctx.node_secret.lock().ok().and_then(|v| *v);
        let default_send = ctx.default_send_api_key.lock().ok().and_then(|v| *v);
        let reset_key = ctx.stateless_reset_key.lock().ok().and_then(|k| *k);
        let local_params = build_local_transport_params(server_cid, local_pub, reset_key);
        let crypto_config = if node_secret.is_some() || default_send.is_some() {
            Some(AssocCryptoConfig {
                provider: CryptoProvider::rust_crypto(),
                role: CryptoRole::Server,
                local_public_key: local_pub,
                local_random: random_bytes_32(&ctx.next_assoc_id),
                send_api_key: default_send,
                node_secret,
            })
        } else {
            None
        };
        let session_key = PeerKey {
            bearer: bearer.to_owned(),
            peer: format!("{peer_str}#cid{}", server_cid.value()),
        };
        let assoc_id = ctx.next_assoc_id.fetch_add(1, Ordering::Relaxed);
        let router = ctx.server_router.lock().ok().and_then(|r| r.clone());
        let encrypt_override = bearer_encrypt_override(&ctx.bearer_encryption, bearer);
        let session = spawn_peer_session(
            &ctx.runtime,
            false,
            bearer,
            &session_key.peer,
            udp_from,
            ctx.egress.clone(),
            ctx.bearer_metrics.clone(),
            ctx.state.clone(),
            ctx.usb_outbound.clone(),
            ctx.ble_outbound.clone(),
            assoc_id,
            PeerEndpointCids {
                local_cid: Some(server_cid),
                peer_cid,
            },
            HandshakeMode::Server,
            local_params,
            None,
            crypto_config,
            encrypt_override,
            None,
            router,
            data.clone(),
        );
        let tx = session.inbound_tx.clone();
        let stats = session.stats.clone();
        {
            let mut map = ctx.peers.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(session_key.clone(), session);
        }
        if let Ok(mut dcids) = ctx.dcid_sessions.lock() {
            dcids.insert(server_cid, session_key.clone());
        }
        if scid_val != 0 {
            if let Ok(mut inits) = ctx.initial_sessions.lock() {
                inits.insert(init_lookup, session_key);
            }
        }
        stats.received_packets.fetch_add(1, Ordering::Relaxed);
        if tx.try_send((link_id, data)).is_err() {
            if let Ok(mut m) = ctx.bearer_metrics.lock() {
                m.entry(bearer.to_owned()).or_default().rx_dropped += 1;
            }
            return false;
        }
        return true;
    }

    if let Ok(prefix) = ShortHeader::decode_prefix(&data) {
        let dcid_key = ctx
            .dcid_sessions
            .lock()
            .ok()
            .and_then(|m| m.get(&prefix.dcid).cloned());
        if let Some(key) = dcid_key {
            if let Some((tx, stats)) = lookup_live_session(ctx, &key) {
                stats.received_packets.fetch_add(1, Ordering::Relaxed);
                if tx.try_send((link_id, data)).is_err() {
                    if let Ok(mut m) = ctx.bearer_metrics.lock() {
                        m.entry(bearer.to_owned()).or_default().rx_dropped += 1;
                    }
                    return false;
                }
                return true;
            }
        }

        let matches_static_server_cid = ctx
            .server_cids
            .lock()
            .ok()
            .and_then(|c| c.local_cid)
            == Some(prefix.dcid);
        if prefix.dcid.value() > 1 && !matches_static_server_cid {
            // Unrecognized dynamic CID (e.g. server restarted mid-stream): emit Stateless Reset.
            if let Some(reset_key) = ctx.stateless_reset_key.lock().ok().and_then(|k| *k) {
                if data.len() >= STATELESS_RESET_MIN_PACKET_LEN {
                    let mut reset_buf = [0u8; 256];
                    if let Ok(Some(n)) =
                        reset_key.encode_for_unknown_cid(&data, prefix.dcid, &mut reset_buf)
                    {
                        let addr = udp_from.map(|(_, a)| a);
                        if emit_bearer_wire(bearer, addr, reset_buf[..n].to_vec(), relay_ctx) {
                            ctx.stateless_resets_sent.fetch_add(1, Ordering::Relaxed);
                            return true;
                        }
                    }
                }
            }
            return false;
        }
    } else {
        return false;
    }

    // Legacy fixed-CID (`dcid == 1`) ShortHeader dispatch (backwards compatible).
    let raw_key = PeerKey {
        bearer: bearer.to_owned(),
        peer: peer_str.to_owned(),
    };
    let effective_key = ctx
        .peer_aliases
        .lock()
        .ok()
        .and_then(|aliases| aliases.get(&raw_key).cloned())
        .unwrap_or(raw_key);

    let existing = {
        let dead_session = {
            let mut map = ctx.peers.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(session) = map.get(&effective_key) {
                if !session.should_reset_on_packet(&data) {
                    return {
                        let tx = session.inbound_tx.clone();
                        let stats = session.stats.clone();
                        drop(map);
                        stats.received_packets.fetch_add(1, Ordering::Relaxed);
                        if tx.try_send((link_id, data)).is_err() {
                            if let Ok(mut m) = ctx.bearer_metrics.lock() {
                                m.entry(bearer.to_owned()).or_default().rx_dropped += 1;
                            }
                            return false;
                        }
                        true
                    };
                }
                map.remove(&effective_key)
            } else {
                None
            }
        };
        if let Some(dead) = dead_session {
            cleanup_session_indexes(ctx, &effective_key);
            dead.shutdown();
        }
        None::<(mpsc::Sender<(LinkId, Vec<u8>)>, Arc<PeerStats>)>
    };
    let (tx, stats) = match existing {
        Some(pair) => pair,
        None => {
            let assoc_id = ctx.next_assoc_id.fetch_add(1, Ordering::Relaxed);
            let cids = ctx.server_cids.lock().map(|c| *c).unwrap_or_default();
            let router = ctx.server_router.lock().ok().and_then(|r| r.clone());
            let node_secret = ctx.node_secret.lock().ok().and_then(|v| *v);
            let default_send = ctx.default_send_api_key.lock().ok().and_then(|v| *v);
            let crypto_config = if node_secret.is_some() || default_send.is_some() {
                Some(AssocCryptoConfig {
                    provider: CryptoProvider::rust_crypto(),
                    role: CryptoRole::Server,
                    local_public_key: None,
                    local_random: [0; 32],
                    send_api_key: default_send,
                    node_secret,
                })
            } else {
                None
            };
            let encrypt_override = bearer_encrypt_override(&ctx.bearer_encryption, &effective_key.bearer);
            let session = spawn_peer_session(
                &ctx.runtime,
                false,
                &effective_key.bearer,
                &effective_key.peer,
                udp_from,
                ctx.egress.clone(),
                ctx.bearer_metrics.clone(),
                ctx.state.clone(),
                ctx.usb_outbound.clone(),
                ctx.ble_outbound.clone(),
                assoc_id,
                cids,
                HandshakeMode::None,
                TransportParameters::default(),
                None,
                crypto_config,
                encrypt_override,
                None,
                router,
                data.clone(),
            );
            let tx = session.inbound_tx.clone();
            let stats = session.stats.clone();
            let mut map = ctx.peers.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(effective_key, session);
            (tx, stats)
        }
    };
    stats.received_packets.fetch_add(1, Ordering::Relaxed);
    if tx.try_send((link_id, data)).is_err() {
        if let Ok(mut m) = ctx.bearer_metrics.lock() {
            m.entry(bearer.to_owned()).or_default().rx_dropped += 1;
        }
        return false;
    }
    true
}

fn is_known_mesh_bearer(metrics: &Mutex<HashMap<String, BearerMetrics>>, bearer: &str) -> bool {
    if matches!(bearer, "usb" | "uart" | "ble" | "now" | "espnow") {
        return true;
    }
    metrics
        .lock()
        .ok()
        .is_some_and(|m| m.contains_key(bearer))
}

#[derive(Clone)]
struct RelayForwardCtx {
    egress: Arc<dyn BearerEgress>,
    bearer_metrics: Arc<Mutex<HashMap<String, BearerMetrics>>>,
    state: Arc<Mutex<HashMap<String, ConnectionStatus>>>,
    usb_outbound: Arc<Mutex<VecDeque<Vec<u8>>>>,
    ble_outbound: Arc<Mutex<VecDeque<Vec<u8>>>>,
    udp_socket: Option<Arc<tokio::net::UdpSocket>>,
    relay_table: Arc<Mutex<XipRelayTable>>,
    forwarded_packets: Arc<AtomicU64>,
    runtime: tokio::runtime::Handle,
}

fn emit_bearer_wire(
    bearer: &str,
    udp_addr: Option<SocketAddr>,
    wire: Vec<u8>,
    ctx: &RelayForwardCtx,
) -> bool {
    if bearer == "udp"
        && let Some(addr) = udp_addr
        && let Some(sock) = &ctx.udp_socket
    {
        if let Ok(mut m) = ctx.bearer_metrics.lock() {
            m.entry("udp".to_owned()).or_default().tx_submitted += 1;
        }
        match sock.try_send_to(&wire, addr) {
            Ok(n) if n == wire.len() => {
                if let Ok(mut m) = ctx.bearer_metrics.lock() {
                    m.entry("udp".to_owned()).or_default().tx_accepted += 1;
                }
                return true;
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                let sock_bg = sock.clone();
                let metrics_bg = ctx.bearer_metrics.clone();
                ctx.runtime.spawn(async move {
                    if sock_bg.send_to(&wire, addr).await.is_ok() {
                        if let Ok(mut m) = metrics_bg.lock() {
                            m.entry("udp".to_owned()).or_default().tx_accepted += 1;
                        }
                    } else if let Ok(mut m) = metrics_bg.lock() {
                        m.entry("udp".to_owned()).or_default().tx_failed += 1;
                    }
                });
                return true;
            }
            _ => {
                if let Ok(mut m) = ctx.bearer_metrics.lock() {
                    m.entry("udp".to_owned()).or_default().tx_failed += 1;
                }
                return false;
            }
        }
    }

    if let Ok(mut m) = ctx.bearer_metrics.lock() {
        let entry = m.entry(bearer.to_owned()).or_default();
        entry.tx_submitted += 1;
        entry.tx_accepted += 1;
    }
    if let Ok(mut st) = ctx.state.lock() {
        st.entry(bearer.to_owned()).or_default().tx_packets += 1;
    }
    if bearer == "usb" || bearer == "uart" {
        if let Ok(mut q) = ctx.usb_outbound.lock() {
            q.push_back(wire.clone());
        }
    } else if bearer == "ble" {
        if let Ok(mut q) = ctx.ble_outbound.lock() {
            q.push_back(wire.clone());
        }
    }
    ctx.egress.send_packet(bearer, &wire);
    true
}

fn try_relay_forward(ctx: &RelayForwardCtx, data: &[u8], now_us: u64) -> Option<bool> {
    let (class, hdr) = classify(data, 0);
    if class != QuicClass::Short {
        return None;
    }
    let entry = {
        let mut table = ctx.relay_table.lock().ok()?;
        table.select(&hdr.dcid, now_us)?
    };
    if entry.kind != QuicKind::Relay {
        return None;
    }
    let target_bearer = link_id_bearer(entry.egress)?;
    let pool = LazyPool::with_default_geometry(1);
    let Ok(mut pkt) = pool.alloc_with_headroom(DEFAULT_HEADROOM) else {
        return Some(false);
    };
    if pkt.append(data).is_err() {
        return Some(false);
    }
    if short_rewrite_packet(&mut pkt, &hdr, &entry.out_cid, 0).is_err() {
        return Some(false);
    }
    let udp_addr = if target_bearer == "udp" {
        decode_hop_addr(&entry.address)
    } else {
        None
    };
    let ok = emit_bearer_wire(target_bearer, udp_addr, pkt.bytes().to_vec(), ctx);
    if ok {
        ctx.forwarded_packets.fetch_add(1, Ordering::Relaxed);
    }
    Some(ok)
}

pub struct BearerRuntime {
    udp_socket: Option<Arc<tokio::net::UdpSocket>>,
    udp_local_addr: Option<SocketAddr>,
    udp_rx_task: Option<JoinHandle<()>>,
    egress: Arc<dyn BearerEgress>,
    bearer_metrics: Arc<Mutex<HashMap<String, BearerMetrics>>>,
    peers: Arc<Mutex<HashMap<PeerKey, PeerSession>>>,
    peer_aliases: Arc<Mutex<HashMap<PeerKey, PeerKey>>>,
    dcid_sessions: Arc<Mutex<HashMap<ConnectionId, PeerKey>>>,
    initial_sessions: Arc<Mutex<HashMap<(String, String, u64), PeerKey>>>,
    relay_table: Arc<Mutex<XipRelayTable>>,
    forwarded_packets: Arc<AtomicU64>,
    server_router: Arc<Mutex<Option<Arc<crate::android_api::AndroidRouter>>>>,
    server_cids: Arc<Mutex<PeerEndpointCids>>,
    local_public_key: Arc<Mutex<Option<[u8; PUBLIC_KEY_COMPRESSED_LEN]>>>,
    node_secret: Arc<Mutex<Option<[u8; 32]>>>,
    peer_send_keys: Arc<Mutex<HashMap<String, [u8; 32]>>>,
    default_send_api_key: Arc<Mutex<Option<[u8; 32]>>>,
    bearer_encryption: Arc<Mutex<HashMap<String, bool>>>,
    stateless_reset_key: Arc<Mutex<Option<StatelessResetKey>>>,
    next_local_cid: Arc<AtomicU64>,
    next_assoc_id: Arc<AtomicU64>,
    stateless_resets_sent: Arc<AtomicU64>,
    stateless_resets_received: Arc<AtomicU64>,
    state: Arc<Mutex<HashMap<String, ConnectionStatus>>>,
    usb_outbound: Arc<Mutex<VecDeque<Vec<u8>>>>,
    ble_outbound: Arc<Mutex<VecDeque<Vec<u8>>>>,
    started: Instant,
    runtime: tokio::runtime::Handle,
}

impl Drop for BearerRuntime {
    fn drop(&mut self) {
        if let Some(task) = self.udp_rx_task.take() {
            task.abort();
        }
        if let Ok(mut peers) = self.peers.lock() {
            for (_, session) in peers.drain() {
                session.shutdown();
            }
        }
    }
}

impl BearerRuntime {
    /// Address of the socket actually attached to the UDP bearer.
    pub fn udp_local_addr(&self) -> Option<SocketAddr> {
        self.udp_local_addr
    }

    /// Install an explicit router for inbound server sessions on this `BearerRuntime`.
    /// Defaults to [`crate::android_api::global_router`] when unset.
    pub fn configure_server_router(&self, router: Arc<crate::android_api::AndroidRouter>) {
        if let Ok(mut slot) = self.server_router.lock() {
            *slot = Some(router);
        }
    }

    /// Configure local/peer Connection IDs applied to newly accepted inbound server sessions.
    pub fn configure_server_cids(&self, cids: PeerEndpointCids) {
        if let Ok(mut slot) = self.server_cids.lock() {
            *slot = cids;
        }
    }

    /// Configure this node's 33-byte compressed P-256 `public_key` (from which `vip6` is derived via
    /// `SHA-256`) and single 32-byte `node_secret` (used to derive per-caller receive `api_key`s).
    pub fn configure_local_identity(
        &self,
        public_key: [u8; PUBLIC_KEY_COMPRESSED_LEN],
        node_secret: [u8; 32],
    ) {
        if let Ok(mut slot) = self.local_public_key.lock() {
            *slot = Some(public_key);
        }
        if let Ok(mut slot) = self.node_secret.lock() {
            *slot = Some(node_secret);
        }
    }

    /// Register a provisioned/derived 32-byte outbound `api_key` (send key) for a target `peer`
    /// address or endpoint identifier.
    pub fn configure_peer_api_key(&self, peer: &str, api_key: [u8; 32]) {
        if let Ok(mut map) = self.peer_send_keys.lock() {
            map.insert(peer.to_owned(), api_key);
        }
    }

    /// Configure a default 32-byte `api_key` used for pre-keyed `ShortHeader` or fallback outbound
    /// associations when no peer-specific entry is registered.
    pub fn configure_default_api_key(&self, api_key: [u8; 32]) {
        if let Ok(mut slot) = self.default_send_api_key.lock() {
            *slot = Some(api_key);
        }
    }

    /// Return this node's ULA `vip6` derived from its configured `public_key`, if set.
    pub fn local_vip6(&self) -> Option<[u8; 16]> {
        self.local_public_key
            .lock()
            .ok()
            .and_then(|k| k.as_ref().map(quic_base::vip6_from_public_key))
    }

    /// Configure the HMAC key used to derive stateless-reset tokens and emit RFC 9000 stateless
    /// resets for unrecognized dynamic `ShortHeader` CIDs.
    pub fn configure_stateless_reset_key(&self, key: StatelessResetKey) {
        if let Ok(mut slot) = self.stateless_reset_key.lock() {
            *slot = Some(key);
        }
    }

    /// Number of stateless-reset packets emitted by this runtime for unknown dynamic CIDs.
    pub fn stateless_resets_sent(&self) -> u64 {
        self.stateless_resets_sent.load(Ordering::Relaxed)
    }

    /// Number of client sessions torn down upon receiving a matching peer stateless-reset packet.
    pub fn stateless_resets_received(&self) -> u64 {
        self.stateless_resets_received.load(Ordering::Relaxed)
    }

    /// Return the peer `vip6` learned via RFC 9000 `Initial` `CRYPTO` for `key`, if any.
    pub fn peer_vip6_for_session(&self, key: &PeerKey) -> Option<[u8; 16]> {
        let map = self.peers.lock().ok()?;
        let session = map.get(key)?;
        session.peer_vip6.lock().ok().and_then(|v| *v)
    }

    /// Return whether the RFC 9000 `Initial` handshake completed on session `key`.
    pub fn is_session_handshake_complete(&self, key: &PeerKey) -> bool {
        let Ok(map) = self.peers.lock() else {
            return false;
        };
        map.get(key)
            .is_some_and(|s| s.handshake_complete.load(Ordering::Acquire))
    }

    /// Return the local CID bound on session `key`, if configured.
    pub fn session_local_cid(&self, key: &PeerKey) -> Option<ConnectionId> {
        self.peers.lock().ok()?.get(key)?.local_cid
    }

    /// Collect all peer `vip6` values observed across currently registered sessions.
    pub fn active_session_vip6s(&self) -> Vec<[u8; 16]> {
        let Ok(map) = self.peers.lock() else {
            return Vec::new();
        };
        map.values()
            .filter_map(|s| s.peer_vip6.lock().ok().and_then(|v| *v))
            .collect()
    }

    /// Install or update a single-hop relay forwarding entry mapping `in_cid -> out_cid` on
    /// `egress_bearer` (`udp`, `usb`, `ble`, `now`) inside this runtime's [`XipRelayTable`].
    pub fn relay_set_hop(
        &self,
        in_cid: u64,
        out_cid: u64,
        egress_bearer: &str,
        udp_peer: Option<SocketAddr>,
    ) -> Result<(), i32> {
        let in_bytes = cid_encode(in_cid).ok_or(ERR_ARG)?;
        let out_bytes = cid_encode(out_cid).ok_or(ERR_ARG)?;
        let (addr, addr_len) = udp_peer.map_or(([0u8; 24], 0), encode_hop_addr);
        let mut hop = RelayHop {
            token: 0,
            link: u32::from(bearer_link_id(egress_bearer).0),
            weight: 1,
            cid_len: out_bytes.len() as u8,
            address_len: addr_len,
            rewritten_dcid: [0u8; 20],
            padding: [0; 4],
            address: addr,
        };
        hop.rewritten_dcid[..out_bytes.len()].copy_from_slice(&out_bytes);
        let mut route = RelayRoute {
            hops: [RelayHop::default(); 4],
            dcid: [0u8; 20],
            dcid_len: in_bytes.len() as u8,
            hop_count: 1,
            endpoint: 0,
            reserved: 0,
        };
        route.hops[0] = hop;
        route.dcid[..in_bytes.len()].copy_from_slice(&in_bytes);
        let mut table = self.relay_table.lock().map_err(|_| ERR_ARG)?;
        let mode = u32::from(table.contains_key(&in_bytes));
        let rc = table.relay_set(RELAY_OWNER_HOST, &route, mode);
        if rc < 0 { Err(rc) } else { Ok(()) }
    }

    /// Remove a managed relay forwarding entry for `in_cid`.
    pub fn relay_remove_cid(&self, in_cid: u64) -> Result<(), i32> {
        let cid = cid_encode(in_cid).ok_or(ERR_ARG)?;
        let mut table = self.relay_table.lock().map_err(|_| ERR_ARG)?;
        let rc = table.relay_remove(RELAY_OWNER_HOST, &cid);
        if rc < 0 { Err(rc) } else { Ok(()) }
    }

    /// Number of short-header QUIC packets rewritten and forwarded via [`XipRelayTable`].
    pub fn relay_forwarded_packets(&self) -> u64 {
        self.forwarded_packets.load(Ordering::Relaxed)
    }

    /// Attach an additional bearer (`extra_bearer`) to an existing peer association
    /// identified by `(primary_bearer, peer)` so one `QuicLinkAssoc` manages multiple
    /// physical bearers simultaneously under distinct [`LinkId`]s.
    pub fn attach_peer_bearer(
        &self,
        primary_bearer: &str,
        peer: &str,
        extra_bearer: &str,
        extra_udp: Option<SocketAddr>,
        extra_peer_cid: Option<ConnectionId>,
    ) -> Result<(), String> {
        if !is_known_mesh_bearer(&self.bearer_metrics, extra_bearer) {
            return Err(format!("unknown Android bearer {extra_bearer}"));
        }
        let udp_pair = match extra_udp {
            Some(addr) => {
                let sock = self
                    .udp_socket
                    .as_ref()
                    .ok_or_else(|| "Android has no UDP bearer".to_owned())?
                    .clone();
                Some((sock, addr))
            }
            None => None,
        };
        let primary_key = PeerKey {
            bearer: primary_bearer.to_owned(),
            peer: peer.to_owned(),
        };
        let (control_tx, default_cid) = {
            let map = self.peers.lock().unwrap_or_else(|e| e.into_inner());
            let session = map
                .get(&primary_key)
                .ok_or_else(|| format!("missing primary session ({primary_bearer}, {peer})"))?;
            let cid = self
                .server_cids
                .lock()
                .map(|c| c.peer_cid)
                .unwrap_or_else(|_| ConnectionId::new(1).expect("valid cid"));
            (session.control_tx.clone(), extra_peer_cid.unwrap_or(cid))
        };
        if let Ok(mut aliases) = self.peer_aliases.lock() {
            aliases.insert(
                PeerKey {
                    bearer: extra_bearer.to_owned(),
                    peer: peer.to_owned(),
                },
                primary_key.clone(),
            );
            if extra_udp.is_none() && peer != "1" {
                aliases.insert(
                    PeerKey {
                        bearer: extra_bearer.to_owned(),
                        peer: "1".to_owned(),
                    },
                    primary_key,
                );
            }
        }
        control_tx
            .send(SessionControl::AddBearer {
                link_id: bearer_link_id(extra_bearer),
                bearer: extra_bearer.to_owned(),
                profile: link_profile_for_bearer(
                    extra_bearer,
                    default_cid,
                    self.bearer_encrypt_override(extra_bearer),
                ),
                udp_target: udp_pair,
            })
            .map_err(|_| "peer session driver stopped".to_owned())
    }

    /// Mark `failed_bearer` down on an active multi-bearer peer association, triggering
    /// immediate packet evacuation and failover onto any healthy remaining bearer.
    pub fn mark_peer_bearer_failed(
        &self,
        primary_bearer: &str,
        peer: &str,
        failed_bearer: &str,
    ) -> bool {
        let key = PeerKey {
            bearer: primary_bearer.to_owned(),
            peer: peer.to_owned(),
        };
        let Ok(map) = self.peers.lock() else {
            return false;
        };
        let Some(session) = map.get(&key) else {
            return false;
        };
        session
            .control_tx
            .send(SessionControl::SetLinkDown {
                link_id: bearer_link_id(failed_bearer),
            })
            .is_ok()
    }

    fn bearer_encrypt_override(&self, bearer: &str) -> Option<bool> {
        bearer_encrypt_override(&self.bearer_encryption, bearer)
    }

    /// Configures per-bearer Short-Header encryption at runtime.
    ///
    /// Stream/serial links (`usb`, `ppp`, `serial`, `tcp`, `uds`, `uart`) default to unencrypted (`false`),
    /// whereas datagram radio/network links (`wifi`, `udp`, `now`, `ble`, `lora`) default to
    /// encrypted (`true`) when keys are present and can be set to `false` here for testing.
    pub fn set_bearer_encryption(&self, bearer: &str, encrypt: bool) {
        if let Ok(mut map) = self.bearer_encryption.lock() {
            map.insert(bearer.to_owned(), encrypt);
        }
        let link_id = bearer_link_id(bearer);
        if let Ok(sessions) = self.peers.lock() {
            for session in sessions.values() {
                let _ = session
                    .control_tx
                    .send(SessionControl::SetLinkEncryption { link_id, encrypt });
            }
        }
    }

    fn session_dispatch_ctx(&self) -> SessionDispatchCtx {
        SessionDispatchCtx {
            peers: self.peers.clone(),
            peer_aliases: self.peer_aliases.clone(),
            dcid_sessions: self.dcid_sessions.clone(),
            initial_sessions: self.initial_sessions.clone(),
            bearer_metrics: self.bearer_metrics.clone(),
            state: self.state.clone(),
            usb_outbound: self.usb_outbound.clone(),
            ble_outbound: self.ble_outbound.clone(),
            egress: self.egress.clone(),
            server_router: self.server_router.clone(),
            server_cids: self.server_cids.clone(),
            local_public_key: self.local_public_key.clone(),
            node_secret: self.node_secret.clone(),
            default_send_api_key: self.default_send_api_key.clone(),
            bearer_encryption: self.bearer_encryption.clone(),
            stateless_reset_key: self.stateless_reset_key.clone(),
            next_local_cid: self.next_local_cid.clone(),
            next_assoc_id: self.next_assoc_id.clone(),
            stateless_resets_sent: self.stateless_resets_sent.clone(),
            stateless_resets_received: self.stateless_resets_received.clone(),
            runtime: self.runtime.clone(),
        }
    }

    fn relay_forward_ctx(&self) -> RelayForwardCtx {
        RelayForwardCtx {
            egress: self.egress.clone(),
            bearer_metrics: self.bearer_metrics.clone(),
            state: self.state.clone(),
            usb_outbound: self.usb_outbound.clone(),
            ble_outbound: self.ble_outbound.clone(),
            udp_socket: self.udp_socket.clone(),
            relay_table: self.relay_table.clone(),
            forwarded_packets: self.forwarded_packets.clone(),
            runtime: self.runtime.clone(),
        }
    }

    pub fn spawn(runtime: tokio::runtime::Handle, egress: Arc<dyn BearerEgress>) -> Arc<Self> {
        Self::spawn_with_udp(runtime, egress, None)
    }

    pub fn spawn_with_udp(
        runtime: tokio::runtime::Handle,
        egress: Arc<dyn BearerEgress>,
        udp_socket: Option<std::net::UdpSocket>,
    ) -> Arc<Self> {
        let mut metrics = HashMap::new();
        for name in ["usb", "ble"] {
            metrics.insert(
                name.to_owned(),
                BearerMetrics {
                    enabled: true,
                    ..Default::default()
                },
            );
        }

        let (udp_tokio, udp_local_addr) = match udp_socket {
            Some(socket) => {
                let _guard = runtime.enter();
                let _ = socket.set_nonblocking(true);
                let local_addr = socket.local_addr().ok();
                match tokio::net::UdpSocket::from_std(socket) {
                    Ok(tokio_sock) => {
                        metrics.insert(
                            "udp".to_owned(),
                            BearerMetrics {
                                enabled: true,
                                ..Default::default()
                            },
                        );
                        (Some(Arc::new(tokio_sock)), local_addr)
                    }
                    Err(error) => {
                        log::error!("failed to attach Android UDP bearer: {error}");
                        (None, None)
                    }
                }
            }
            None => (None, None),
        };

        let bearer_metrics = Arc::new(Mutex::new(metrics));
        let peers = Arc::new(Mutex::new(HashMap::new()));
        let peer_aliases = Arc::new(Mutex::new(HashMap::new()));
        let dcid_sessions = Arc::new(Mutex::new(HashMap::new()));
        let initial_sessions = Arc::new(Mutex::new(HashMap::new()));
        let relay_table = Arc::new(Mutex::new(XipRelayTable::host()));
        let forwarded_packets = Arc::new(AtomicU64::new(0));
        let server_router = Arc::new(Mutex::new(None));
        let server_cids = Arc::new(Mutex::new(PeerEndpointCids::default()));
        let local_public_key = Arc::new(Mutex::new(None));
        let node_secret = Arc::new(Mutex::new(None));
        let peer_send_keys = Arc::new(Mutex::new(HashMap::new()));
        let default_send_api_key = Arc::new(Mutex::new(None));
        let bearer_encryption = Arc::new(Mutex::new(HashMap::new()));
        let stateless_reset_key = Arc::new(Mutex::new(None));
        let next_local_cid = Arc::new(AtomicU64::new(2));
        let next_assoc_id = Arc::new(AtomicU64::new(1));
        let stateless_resets_sent = Arc::new(AtomicU64::new(0));
        let stateless_resets_received = Arc::new(AtomicU64::new(0));
        let state = Arc::new(Mutex::new(HashMap::new()));
        let usb_outbound = Arc::new(Mutex::new(VecDeque::new()));
        let ble_outbound = Arc::new(Mutex::new(VecDeque::new()));

        let mut this = Self {
            udp_socket: udp_tokio.clone(),
            udp_local_addr,
            udp_rx_task: None,
            egress,
            bearer_metrics,
            peers,
            peer_aliases,
            dcid_sessions,
            initial_sessions,
            relay_table,
            forwarded_packets,
            server_router,
            server_cids,
            local_public_key,
            node_secret,
            peer_send_keys,
            default_send_api_key,
            bearer_encryption,
            stateless_reset_key,
            next_local_cid,
            next_assoc_id,
            stateless_resets_sent,
            stateless_resets_received,
            state,
            usb_outbound,
            ble_outbound,
            started: Instant::now(),
            runtime: runtime.clone(),
        };

        if let Some(sock) = udp_tokio {
            let weak_metrics = this.bearer_metrics.clone();
            let dispatch_ctx = this.session_dispatch_ctx();
            let relay_ctx = this.relay_forward_ctx();
            let started = this.started;
            let sock_for_rx = sock.clone();
            let rx_task = runtime.spawn(async move {
                let mut buf = vec![0u8; 2048];
                loop {
                    let (len, from) = match sock_for_rx.recv_from(&mut buf).await {
                        Ok(pair) => pair,
                        Err(_) => break,
                    };
                    if len == 0 {
                        continue;
                    }
                    let data = buf[..len].to_vec();
                    if let Ok(mut m) = weak_metrics.lock() {
                        m.entry("udp".to_owned()).or_default().rx_packets += 1;
                    }
                    let now_us = started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
                    let peer_str = from.to_string();
                    let _ = dispatch_inbound_packet(
                        &dispatch_ctx,
                        &relay_ctx,
                        "udp",
                        &peer_str,
                        Some((sock.clone(), from)),
                        data,
                        now_us,
                    );
                }
            });
            this.udp_rx_task = Some(rx_task);
        }

        Arc::new(this)
    }

    fn resolve_send_api_key(&self, peer: &str) -> Option<[u8; 32]> {
        self.peer_send_keys
            .lock()
            .ok()
            .and_then(|m| m.get(peer).copied())
            .or_else(|| self.default_send_api_key.lock().ok().and_then(|k| *k))
    }

    pub fn open_client_session(
        &self,
        bearer: &str,
        peer: &str,
        udp_target: Option<SocketAddr>,
        cids: PeerEndpointCids,
        max_mtu_override: Option<usize>,
    ) -> Result<(TokioMux, PeerKey), String> {
        let key = PeerKey {
            bearer: bearer.to_owned(),
            peer: peer.to_owned(),
        };
        let prev = {
            let mut map = self.peers.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&key)
        };
        if let Some(existing) = prev {
            cleanup_session_indexes(&self.session_dispatch_ctx(), &key);
            existing.shutdown();
        }
        let udp_pair = match udp_target {
            Some(addr) => {
                let sock = self
                    .udp_socket
                    .as_ref()
                    .ok_or_else(|| "Android has no UDP bearer".to_owned())?
                    .clone();
                Some((sock, addr))
            }
            None => None,
        };
        let assoc_id = self.next_assoc_id.fetch_add(1, Ordering::Relaxed);
        let crypto_config = self.resolve_send_api_key(peer).map(|api_key| AssocCryptoConfig {
            provider: CryptoProvider::rust_crypto(),
            role: CryptoRole::Client,
            local_public_key: None,
            local_random: [0; 32],
            send_api_key: Some(api_key),
            node_secret: None,
        });
        let encrypt_override = self.bearer_encrypt_override(bearer);
        let session = spawn_peer_session(
            &self.runtime,
            true,
            bearer,
            peer,
            udp_pair,
            self.egress.clone(),
            self.bearer_metrics.clone(),
            self.state.clone(),
            self.usb_outbound.clone(),
            self.ble_outbound.clone(),
            assoc_id,
            cids,
            HandshakeMode::None,
            TransportParameters::default(),
            None,
            crypto_config,
            encrypt_override,
            max_mtu_override,
            None,
            Vec::new(),
        );
        let mux = session.mux.clone();
        if let Some(local_cid) = cids.local_cid
            && local_cid.value() > 1
            && let Ok(mut dcids) = self.dcid_sessions.lock()
        {
            dcids.insert(local_cid, key.clone());
        }
        self.peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.clone(), session);
        Ok((mux, key))
    }

    /// Open a client session using the RFC 9000 `Initial` handshake (`DMESH_QUIC_VERSION`),
    /// allocating a fresh dynamic `client_cid >= 2`, advertising this node's `public_key` +
    /// `verifier` and stateless-reset token inside `CRYPTO (0x06)`, and registering `client_cid`
    /// in `dcid_sessions` before returning so Server `Initial` and encrypted `ShortHeader` replies
    /// route back unconditionally.
    pub fn open_handshake_client_session(
        &self,
        bearer: &str,
        peer: &str,
        udp_target: Option<SocketAddr>,
        initial_dcid: Option<ConnectionId>,
        max_mtu_override: Option<usize>,
    ) -> Result<(TokioMux, PeerKey), String> {
        let client_cid = alloc_local_cid(&self.next_local_cid);
        let local_pub = self.local_public_key.lock().ok().and_then(|v| *v);
        let send_api_key = self.resolve_send_api_key(peer);
        let reset_key = self.stateless_reset_key.lock().ok().and_then(|k| *k);
        let local_params = build_local_transport_params(client_cid, local_pub, reset_key);
        let crypto_config = send_api_key.map(|api_key| AssocCryptoConfig {
            provider: CryptoProvider::rust_crypto(),
            role: CryptoRole::Client,
            local_public_key: local_pub,
            local_random: random_bytes_32(&self.next_assoc_id),
            send_api_key: Some(api_key),
            node_secret: None,
        });
        let key = PeerKey {
            bearer: bearer.to_owned(),
            peer: format!("{peer}#cid{}", client_cid.value()),
        };
        let udp_pair = match udp_target {
            Some(addr) => {
                let sock = self
                    .udp_socket
                    .as_ref()
                    .ok_or_else(|| "Android has no UDP bearer".to_owned())?
                    .clone();
                Some((sock, addr))
            }
            None => None,
        };
        let assoc_id = self.next_assoc_id.fetch_add(1, Ordering::Relaxed);
        let cids = PeerEndpointCids {
            local_cid: Some(client_cid),
            peer_cid: initial_dcid.unwrap_or_else(|| ConnectionId::new(1).expect("valid cid")),
        };
        if let Ok(mut dcids) = self.dcid_sessions.lock() {
            dcids.insert(client_cid, key.clone());
        }
        let encrypt_override = self.bearer_encrypt_override(bearer);
        let session = spawn_peer_session(
            &self.runtime,
            true,
            bearer,
            &key.peer,
            udp_pair,
            self.egress.clone(),
            self.bearer_metrics.clone(),
            self.state.clone(),
            self.usb_outbound.clone(),
            self.ble_outbound.clone(),
            assoc_id,
            cids,
            HandshakeMode::Client,
            local_params,
            initial_dcid,
            crypto_config,
            encrypt_override,
            max_mtu_override,
            None,
            Vec::new(),
        );
        let mux = session.mux.clone();
        self.peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.clone(), session);
        Ok((mux, key))
    }

    /// Execute a shared `mesh::wire::exchange_cbor_stream` over a fresh RFC 9000 `Initial`
    /// handshake session (1-RTT coalesced `Initial + CRYPTO + STREAM`).
    pub async fn request_cbor_handshake(
        &self,
        bearer: &str,
        peer: &str,
        udp_target: Option<SocketAddr>,
        request: &mesh::tagged::TaggedRecord,
        body: &[u8],
    ) -> Result<mesh::wire::CborStreamFrame, String> {
        if !is_known_mesh_bearer(&self.bearer_metrics, bearer) {
            return Err(format!("unknown Android bearer {bearer}"));
        }
        let (mux, key) =
            self.open_handshake_client_session(bearer, peer, udp_target, None, None)?;
        let res = Self::request_cbor_on_mux(&mux, request, body).await;
        self.close_peer_session(&key);
        res
    }

    pub fn close_peer_session(&self, key: &PeerKey) {
        cleanup_session_indexes(&self.session_dispatch_ctx(), key);
        if let Ok(mut map) = self.peers.lock() {
            if let Some(session) = map.remove(key) {
                session.shutdown();
            }
        }
    }

    pub async fn request(&self, bearer: &str, record: &[u8]) -> Result<Vec<u8>, String> {
        if !is_known_mesh_bearer(&self.bearer_metrics, bearer) {
            return Err(format!("unknown Android bearer {bearer}"));
        }
        self.set_open(bearer);
        let (mux, key) = self.open_client_session(
            bearer,
            "1",
            None,
            PeerEndpointCids::default(),
            None,
        )?;
        let operation = async {
            let mut stream = mux
                .open_bidi()
                .await
                .map_err(|error| format!("open request stream: {error}"))?;
            let response = quic_tools::exchange(&mut stream, &[record])
                .await
                .map_err(|error| format!("request exchange: {error}"))?;
            Ok(response)
        };
        let result: Result<Vec<u8>, String> = match tokio::time::timeout(REQUEST_TIMEOUT, operation)
            .await
        {
            Ok(inner) => inner,
            Err(_) => Err("Android bearer request timed out".to_owned()),
        };
        self.close_peer_session(&key);
        match result {
            Ok(response) => {
                if let Ok(mut state) = self.state.lock() {
                    let status = state.entry(bearer.to_owned()).or_default();
                    status.open = false;
                    status.complete = true;
                    status.last_response = response.clone();
                }
                Ok(response)
            }
            Err(error) => {
                self.set_error(bearer, error.clone());
                Err(error)
            }
        }
    }

    /// Execute a shared `mesh::wire::exchange_cbor_stream` exchange (`[CBOR map][optional raw body]`)
    /// over `bearer` using explicit endpoint Connection IDs (`cids`).
    pub async fn request_cbor_with_cids(
        &self,
        bearer: &str,
        peer: &str,
        udp_target: Option<SocketAddr>,
        cids: PeerEndpointCids,
        request: &mesh::tagged::TaggedRecord,
        body: &[u8],
    ) -> Result<mesh::wire::CborStreamFrame, String> {
        if !is_known_mesh_bearer(&self.bearer_metrics, bearer) {
            return Err(format!("unknown Android bearer {bearer}"));
        }
        let (mux, key) = self.open_client_session(bearer, peer, udp_target, cids, None)?;
        let res = Self::request_cbor_on_mux(&mux, request, body).await;
        self.close_peer_session(&key);
        res
    }

    /// Execute a shared `mesh::wire::exchange_cbor_stream` on an already-open [`TokioMux`] session.
    pub async fn request_cbor_on_mux(
        mux: &TokioMux,
        request: &mesh::tagged::TaggedRecord,
        body: &[u8],
    ) -> Result<mesh::wire::CborStreamFrame, String> {
        let operation = async {
            let mut stream = mux
                .open_bidi()
                .await
                .map_err(|error| format!("open request stream: {error}"))?;
            mesh::wire::exchange_cbor_stream(&mut stream, request, body)
                .await
                .map_err(|error| format!("request cbor exchange: {error}"))
        };
        tokio::time::timeout(REQUEST_TIMEOUT, operation)
            .await
            .map_err(|_| "Android CBOR request timed out".to_owned())?
    }

    /// Run a probe with this node as the QUIC client: call the probed node's
    /// registered `probe.handler` and validate the payload that follows its
    /// response header. `destination` is `udp://HOST:PORT`, `usb://` or `ble://`.
    pub async fn probe(
        &self,
        destination: &quic_tools::ProbeDestination,
        request: quic_tools::ProbeServiceRequest,
        timeout: Duration,
    ) -> Result<quic_tools::StreamProbeResult, String> {
        self.probe_with_cids(destination, PeerEndpointCids::default(), request, timeout)
            .await
    }

    pub async fn probe_with_cids(
        &self,
        destination: &quic_tools::ProbeDestination,
        cids: PeerEndpointCids,
        request: quic_tools::ProbeServiceRequest,
        timeout: Duration,
    ) -> Result<quic_tools::StreamProbeResult, String> {
        let (bearer, peer_str, udp_target) = match destination.scheme() {
            "udp" => {
                let address = dmesh_discovery::endpoint::parse_udp_endpoint(
                    destination.target(),
                    &dmesh_discovery::endpoint::EndpointDefaults {
                        port: dmesh_discovery::DEFAULT_EVENT_PORT,
                        scope: None,
                    },
                )
                .map_err(|error| error.to_string())?
                .ok_or("invalid udp probe destination")?;
                if self.udp_socket.is_none() {
                    return Err("Android has no UDP bearer".to_owned());
                }
                ("udp", address.to_string(), Some(address))
            }
            scheme @ ("usb" | "ble") => {
                if !is_known_mesh_bearer(&self.bearer_metrics, scheme) {
                    return Err(format!("unknown Android bearer {scheme}"));
                }
                (scheme, "1".to_owned(), None)
            }
            other => return Err(format!("Android cannot probe over {other}://")),
        };

        let (mux, key) = self.open_client_session(bearer, &peer_str, udp_target, cids, None)?;
        let res = Self::probe_on_mux(&mux, request, timeout).await;
        self.close_peer_session(&key);
        res
    }

    pub async fn probe_on_mux(
        mux: &TokioMux,
        request: quic_tools::ProbeServiceRequest,
        timeout: Duration,
    ) -> Result<quic_tools::StreamProbeResult, String> {
        static NEXT_PROBE_ID: AtomicU64 = AtomicU64::new(1);
        let operation = async {
            let mut header = [0u8; quic_tools::PROBE_REQUEST_MAX];
            let mut outbound = request;
            outbound.peer = None;
            let id = NEXT_PROBE_ID.fetch_add(1, Ordering::Relaxed);
            let used = quic_tools::encode_probe_handler_request(outbound, id, &mut header)
                .ok_or("probe request does not fit a probe.handler header")?;
            let result = quic_tools::probe_mux(mux, &header[..used], outbound)
                .await
                .map_err(|error| format!("probe exchange: {error}"))?;
            Ok(result)
        };
        tokio::time::timeout(timeout, operation)
            .await
            .map_err(|_| "Android probe timed out".to_owned())?
    }

    pub async fn telemetry(&self) -> Option<crate::android_api::TelemetryQuicResponse> {
        let peers = self.peers.lock().ok()?;
        let mut resp = crate::android_api::TelemetryQuicResponse::default();
        for session in peers.values() {
            if session.is_alive() {
                resp.live_associations += 1;
            }
            let rx = session.stats.received_packets.load(Ordering::Relaxed);
            let tx = session.stats.sent_packets.load(Ordering::Relaxed);
            resp.received_packets += rx;
            resp.sent_packets += tx;
            resp.received_stream_packets += rx;
            resp.sent_stream_packets += tx;
            resp.retransmitted_packets +=
                session.stats.retransmitted_packets.load(Ordering::Relaxed);
            resp.loss_events += session.stats.loss_events.load(Ordering::Relaxed);
            resp.submission_failures += session.stats.submission_failures.load(Ordering::Relaxed);
        }
        if let Ok(metrics) = self.bearer_metrics.lock() {
            for m in metrics.values() {
                resp.received_packets = resp.received_packets.max(m.rx_packets);
                resp.sent_packets = resp.sent_packets.max(m.tx_accepted);
                resp.submission_failures = resp.submission_failures.max(m.tx_failed);
            }
        }
        Some(resp)
    }

    /// Per-association and per-bearer rows of the node.
    pub async fn rows(
        &self,
    ) -> Option<(
        Vec<crate::android_api::QuicAssociation>,
        Vec<crate::android_api::BearerCounters>,
    )> {
        let associations = {
            let peers = self.peers.lock().ok()?;
            peers
                .values()
                .filter(|s| s.is_alive())
                .map(|s| s.stats.to_quic_association())
                .collect::<Vec<_>>()
        };
        let bearers = {
            let metrics = self.bearer_metrics.lock().ok()?;
            let mut rows = Vec::with_capacity(metrics.len());
            for name in ["usb", "ble", "udp"] {
                if let Some(m) = metrics.get(name) {
                    rows.push(crate::android_api::BearerCounters {
                        name: Some(name.to_owned()),
                        state: Some(u8::from(m.enabled)),
                        tx_submitted: Some(m.tx_submitted),
                        tx_accepted: Some(m.tx_accepted),
                        tx_failed: Some(m.tx_failed),
                        tx_busy: Some(m.tx_busy),
                        rx_packets: Some(m.rx_packets),
                        rx_dropped: Some(m.rx_dropped),
                        queue_depth: Some(0),
                        ..Default::default()
                    });
                }
            }
            rows
        };
        Some((associations, bearers))
    }

    pub fn inject_usb(&self, data: &[u8]) -> bool {
        self.packet("usb", data)
    }

    pub fn inject_ble(&self, data: &[u8]) -> bool {
        self.packet("ble", data)
    }

    pub fn take_usb(&self) -> Option<Vec<u8>> {
        self.usb_outbound.lock().ok()?.pop_front()
    }

    pub fn take_ble(&self) -> Option<Vec<u8>> {
        self.ble_outbound.lock().ok()?.pop_front()
    }

    fn open(&self, bearer: &str, args: &str) -> bool {
        let has_bearer = self
            .bearer_metrics
            .lock()
            .ok()
            .is_some_and(|m| m.contains_key(bearer));
        if !has_bearer {
            return false;
        }
        let (component, method, id) = parse_request_args(args);
        let mut wire = [0_u8; 64];
        let Some(used) =
            tagged::encode_numeric_empty_request(component as u32, method as u32, id, &mut wire)
        else {
            self.set_error(bearer, "unable to encode bearer request".to_owned());
            return false;
        };
        let runtime = current();
        let bearer = bearer.to_owned();
        let record = wire[..used].to_vec();
        self.runtime.spawn(async move {
            if let Some(runtime) = runtime {
                if let Err(error) = runtime.request(&bearer, &record).await {
                    log::warn!("Android bearer request failed: {error}");
                }
            }
        });
        true
    }

    pub fn inject_now(&self, data: &[u8]) -> bool {
        self.packet("now", data)
    }

    fn packet(&self, bearer: &str, data: &[u8]) -> bool {
        if data.is_empty() || data.len() > PACKET {
            return false;
        }
        if !is_known_mesh_bearer(&self.bearer_metrics, bearer) {
            return false;
        }
        if let Ok(mut m) = self.bearer_metrics.lock() {
            m.entry(bearer.to_owned()).or_default().rx_packets += 1;
        }
        if let Ok(mut state) = self.state.lock() {
            state.entry(bearer.to_owned()).or_default().rx_packets += 1;
        }
        let dispatch_ctx = self.session_dispatch_ctx();
        let relay_ctx = self.relay_forward_ctx();
        dispatch_inbound_packet(
            &dispatch_ctx,
            &relay_ctx,
            bearer,
            "1",
            None,
            data.to_vec(),
            self.now_us(),
        )
    }

    fn close(&self, bearer: &str) {
        if let Ok(mut state) = self.state.lock() {
            state.remove(bearer);
        }
        let ctx = self.session_dispatch_ctx();
        let removed: Vec<(PeerKey, PeerSession)> = {
            let mut map = self.peers.lock().unwrap_or_else(|e| e.into_inner());
            let keys: Vec<PeerKey> = map
                .keys()
                .filter(|k| k.bearer == bearer)
                .cloned()
                .collect();
            keys.into_iter()
                .filter_map(|k| map.remove(&k).map(|s| (k, s)))
                .collect()
        };
        for (key, session) in removed {
            cleanup_session_indexes(&ctx, &key);
            session.shutdown();
        }
        if let Ok(mut aliases) = self.peer_aliases.lock() {
            aliases.retain(|k, v| k.bearer != bearer && v.bearer != bearer);
        }
    }

    fn connection_status(&self, bearer: &str) -> Option<Value> {
        self.state
            .lock()
            .ok()?
            .get(bearer)
            .map(ConnectionStatus::json)
    }

    fn set_open(&self, bearer: &str) {
        if let Ok(mut state) = self.state.lock() {
            state.insert(
                bearer.to_owned(),
                ConnectionStatus {
                    open: true,
                    ..Default::default()
                },
            );
        }
    }

    fn set_error(&self, bearer: &str, error: String) {
        if let Ok(mut state) = self.state.lock() {
            let status = state.entry(bearer.to_owned()).or_default();
            status.open = false;
            status.error = Some(error);
        }
    }

    fn now_us(&self) -> u64 {
        self.started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64
    }
}

fn bearer_encrypt_override(
    overrides: &Arc<Mutex<HashMap<String, bool>>>,
    bearer: &str,
) -> Option<bool> {
    overrides
        .lock()
        .ok()
        .and_then(|map| map.get(bearer).copied())
}

fn apply_session_control(
    ctrl: SessionControl,
    assoc: &mut QuicLinkAssoc<LazyPacket>,
    link_targets: &mut HashMap<LinkId, BearerLinkTarget>,
    now_us: u64,
) {
    match ctrl {
        SessionControl::AddBearer {
            link_id,
            bearer,
            profile,
            udp_target,
        } => {
            assoc.set_now_us(now_us);
            assoc.upsert_link(link_id, profile);
            link_targets.insert(link_id, BearerLinkTarget { bearer, udp_target });
        }
        SessionControl::SetLinkDown { link_id } => {
            let _ = assoc.fail_link(link_id, false, now_us);
        }
        SessionControl::SetLinkEncryption { link_id, encrypt } => {
            if let Some(link) = assoc.link_mut(link_id) {
                link.profile.encrypt = encrypt;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_peer_session(
    runtime: &tokio::runtime::Handle,
    is_client: bool,
    bearer: &str,
    peer: &str,
    udp_target: Option<(Arc<tokio::net::UdpSocket>, SocketAddr)>,
    egress: Arc<dyn BearerEgress>,
    bearer_metrics: Arc<Mutex<HashMap<String, BearerMetrics>>>,
    state: Arc<Mutex<HashMap<String, ConnectionStatus>>>,
    usb_outbound: Arc<Mutex<VecDeque<Vec<u8>>>>,
    ble_outbound: Arc<Mutex<VecDeque<Vec<u8>>>>,
    assoc_id: u64,
    cids: PeerEndpointCids,
    handshake_mode: HandshakeMode,
    local_params: TransportParameters,
    initial_dcid: Option<ConnectionId>,
    crypto_config: Option<AssocCryptoConfig>,
    encrypt_override: Option<bool>,
    max_mtu_override: Option<usize>,
    server_router: Option<Arc<crate::android_api::AndroidRouter>>,
    first_pkt: Vec<u8>,
) -> PeerSession {
    let _guard = runtime.enter();
    let (mux, mut acceptor) = TokioMux::spawn(is_client, TokioMuxConfig::default());
    let (mux_to_link_tx, mut mux_to_link_rx) = mpsc::channel::<Vec<u8>>(CHANNEL_CAPACITY);
    let (link_to_mux_tx, link_to_mux_rx) = mpsc::channel::<Vec<u8>>(CHANNEL_CAPACITY);
    let (inbound_tx, mut inbound_rx) = mpsc::channel::<(LinkId, Vec<u8>)>(CHANNEL_CAPACITY);
    let (control_tx, mut control_rx) = mpsc::unbounded_channel::<SessionControl>();

    let (_, bearer_mtu, cost) = bearer_tier_mtu_cost(bearer);
    let effective_mtu = max_mtu_override.map_or(bearer_mtu, |cap| cap.min(bearer_mtu));
    let link_encrypt = encrypt_override.unwrap_or_else(|| default_bearer_encryption(bearer));
    let outer_overhead = if handshake_mode == HandshakeMode::None {
        QuicLinkAssoc::<LazyPacket>::MAX_OUTER_HEADER_OVERHEAD
            + if crypto_config.is_some() && link_encrypt {
                AEAD_TAG_LEN
            } else {
                0
            }
    } else {
        QuicLinkAssoc::<LazyPacket>::MAX_INITIAL_OUTER_OVERHEAD
    };
    let mux_mtu = effective_mtu.saturating_sub(outer_overhead);
    mux.add_packet_link(mux_to_link_tx, link_to_mux_rx, mux_mtu, cost);

    let stats = PeerStats::new(assoc_id, bearer, peer);
    let stats_driver = stats.clone();
    let active_streams = Arc::new(AtomicUsize::new(0));
    let handled_streams = Arc::new(AtomicU64::new(0));
    let last_finished_ms = Arc::new(AtomicU64::new(0));
    let session_started = Instant::now();
    let peer_vip6 = Arc::new(Mutex::new(None));
    let peer_vip6_driver = peer_vip6.clone();
    let peer_reset_token = Arc::new(Mutex::new(None));
    let peer_reset_token_driver = peer_reset_token.clone();
    let handshake_complete = Arc::new(AtomicBool::new(handshake_mode == HandshakeMode::None));
    let handshake_complete_driver = handshake_complete.clone();
    let primary_bearer = bearer.to_owned();
    let primary_link_id = bearer_link_id(bearer);
    let initial_profile = link_profile_for_bearer(bearer, cids.peer_cid, encrypt_override);
    let peer_name = peer.to_owned();

    let driver_task = runtime.spawn(async move {
        let pool = LazyPool::with_default_geometry(256);
        let assoc_config = AssocConfig {
            local_cid: cids.local_cid,
            default_peer_cid: cids.peer_cid,
            handshake_mode,
            local_params,
            initial_dcid,
            ..AssocConfig::default()
        };
        let mut assoc = QuicLinkAssoc::<LazyPacket>::new(assoc_config);
        if let Some(cfg) = crypto_config {
            if let Err(err) = assoc.set_crypto_config(cfg) {
                log::warn!("failed to apply QUIC crypto config for {peer_name}: {err:?}");
                return;
            }
        }
        assoc.upsert_link(primary_link_id, initial_profile);
        let mut link_targets: HashMap<LinkId, BearerLinkTarget> = HashMap::new();
        link_targets.insert(
            primary_link_id,
            BearerLinkTarget {
                bearer: primary_bearer,
                udp_target,
            },
        );
        let start = Instant::now();
        let mut pending_mux_frames: VecDeque<Vec<u8>> = VecDeque::new();

        loop {
            let now_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
            assoc.set_now_us(now_us);

            while let Ok(ctrl) = control_rx.try_recv() {
                apply_session_control(ctrl, &mut assoc, &mut link_targets, now_us);
            }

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
                let wire = out.packet.bytes().to_vec();
                let target = link_targets.get(&out.link_id).cloned();
                let outcome = match target {
                    Some(BearerLinkTarget {
                        bearer: target_bearer,
                        udp_target: Some((sock, peer_addr)),
                    }) => {
                        if let Ok(mut m) = bearer_metrics.lock() {
                            m.entry(target_bearer.clone()).or_default().tx_submitted += 1;
                        }
                        match sock.send_to(&wire, peer_addr).await {
                            Ok(sent) if sent == wire.len() => {
                                if let Ok(mut m) = bearer_metrics.lock() {
                                    m.entry(target_bearer).or_default().tx_accepted += 1;
                                }
                                stats_driver.sent_packets.fetch_add(1, Ordering::Relaxed);
                                LinkTxOutcome::Sent
                            }
                            _ => {
                                if let Ok(mut m) = bearer_metrics.lock() {
                                    m.entry(target_bearer).or_default().tx_failed += 1;
                                }
                                stats_driver
                                    .submission_failures
                                    .fetch_add(1, Ordering::Relaxed);
                                LinkTxOutcome::Failed
                            }
                        }
                    }
                    Some(BearerLinkTarget {
                        bearer: target_bearer,
                        udp_target: None,
                    }) => {
                        if let Ok(mut m) = bearer_metrics.lock() {
                            let entry = m.entry(target_bearer.clone()).or_default();
                            entry.tx_submitted += 1;
                            entry.tx_accepted += 1;
                        }
                        if let Ok(mut st) = state.lock() {
                            st.entry(target_bearer.clone()).or_default().tx_packets += 1;
                        }
                        if target_bearer == "usb" || target_bearer == "uart" {
                            if let Ok(mut q) = usb_outbound.lock() {
                                q.push_back(wire.clone());
                            }
                        } else if target_bearer == "ble" {
                            if let Ok(mut q) = ble_outbound.lock() {
                                q.push_back(wire.clone());
                            }
                        }
                        egress.send_packet(&target_bearer, &wire);
                        stats_driver.sent_packets.fetch_add(1, Ordering::Relaxed);
                        LinkTxOutcome::Sent
                    }
                    None => LinkTxOutcome::Failed,
                };
                let done_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                assoc.on_driver_complete(out.link_id, out.packet_number, outcome, done_us);
            }

            let mut total_retrans = 0u64;
            let mut total_losses = 0u64;
            for &lid in link_targets.keys() {
                if let Some(link) = assoc.link(lid) {
                    total_retrans += link.stats.retransmissions_sent;
                    total_losses += link.stats.packets_lost;
                }
            }
            stats_driver
                .retransmitted_packets
                .store(total_retrans, Ordering::Relaxed);
            stats_driver
                .loss_events
                .store(total_losses, Ordering::Relaxed);

            let now_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
            let sleep_dur = match assoc.next_deadline_us() {
                Some(dl) => Duration::from_micros(dl.saturating_sub(now_us).max(500)),
                None if !pending_mux_frames.is_empty() => Duration::from_millis(2),
                None => Duration::from_millis(25),
            };

            tokio::select! {
                biased;
                maybe_ctrl = control_rx.recv() => {
                    if let Some(ctrl) = maybe_ctrl {
                        let apply_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                        apply_session_control(ctrl, &mut assoc, &mut link_targets, apply_us);
                    }
                }
                maybe_in = inbound_rx.recv() => {
                    let Some((in_link_id, raw_in)) = maybe_in else {
                        break;
                    };
                    if let Ok(mut pkt) = pool.alloc_with_headroom(DEFAULT_HEADROOM) {
                        if pkt.append(&raw_in).is_ok() {
                            let rx_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                            match assoc.receive_packet(in_link_id, pkt, rx_us) {
                                Ok(outcome) => {
                                    if let Some(vip6) = assoc.peer_vip6() {
                                        if let Ok(mut slot) = peer_vip6_driver.lock() {
                                            *slot = Some(vip6);
                                        }
                                    }
                                    if let Some(tok) = assoc.peer_stateless_reset_token() {
                                        if let Ok(mut slot) = peer_reset_token_driver.lock() {
                                            *slot = Some(tok);
                                        }
                                    }
                                    handshake_complete_driver
                                        .store(assoc.is_handshake_complete(), Ordering::Release);
                                    if let Some(mux_pkt) = outcome.mux_packet {
                                        let bytes = mux_pkt.bytes().to_vec();
                                        drop(mux_pkt);
                                        if link_to_mux_tx.send(bytes).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                                Err(_) => {
                                    if assoc
                                        .peer_stateless_reset_token()
                                        .is_some_and(|tok| tok.matches_packet(&raw_in))
                                    {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                maybe_raw = mux_to_link_rx.recv(), if pending_mux_frames.len() < CHANNEL_CAPACITY => {
                    match maybe_raw {
                        Some(raw) => {
                            pending_mux_frames.push_back(raw);
                            while pending_mux_frames.len() < CHANNEL_CAPACITY {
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
                _ = tokio::time::sleep(sleep_dur) => {}
            }
        }
    });

    let accept_task = if !is_client {
        let active_clone = active_streams.clone();
        let handled_clone = handled_streams.clone();
        let finished_clone = last_finished_ms.clone();
        Some(runtime.spawn(async move {
            while let Some(stream) = acceptor.accept().await {
                let router = server_router.clone();
                let active = active_clone.clone();
                let handled = handled_clone.clone();
                let finished = finished_clone.clone();
                active.fetch_add(1, Ordering::AcqRel);
                tokio::spawn(async move {
                    serve_android_stream(stream, router).await;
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
        }))
    } else {
        None
    };

    PeerSession {
        mux,
        inbound_tx,
        control_tx,
        driver_task,
        accept_task,
        stats,
        is_client,
        active_streams,
        handled_streams,
        last_finished_ms,
        first_pkt,
        started: session_started,
        local_cid: cids.local_cid,
        peer_vip6,
        peer_reset_token,
        handshake_complete,
    }
}

async fn serve_android_stream(
    stream: MuxStream,
    router: Option<Arc<crate::android_api::AndroidRouter>>,
) {
    // One router serves every ingress, as handler streams (a header, then an
    // optional raw body). A method Android does not implement is not
    // registered and receives the shared numeric error, so a correlated
    // request is never left without a reply. Network peers are not local
    // ingress.
    let target_router = router
        .as_deref()
        .unwrap_or_else(|| crate::android_api::global_router());
    if let Err(error) = target_router.serve_stream(stream, false).await {
        log::warn!("Android QUIC stream failed: {error}");
    }
}

fn parse_request_args(args: &str) -> (u64, u64, u64) {
    let (mut component, mut method, mut id) = (104, 83, 1);
    for part in args.split_whitespace() {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        let Ok(value) = value.parse::<u64>() else {
            continue;
        };
        match key {
            "component" => component = value,
            "method" => method = value,
            "id" => id = value,
            _ => {}
        }
    }
    (component, method, id)
}

fn hex(value: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(value.len() * 2);
    for byte in value {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

static CURRENT: OnceLock<Mutex<Option<Arc<BearerRuntime>>>> = OnceLock::new();

fn slot() -> &'static Mutex<Option<Arc<BearerRuntime>>> {
    CURRENT.get_or_init(|| Mutex::new(None))
}

pub fn set_current(runtime: Option<Arc<BearerRuntime>>) {
    if let Ok(mut slot) = slot().lock() {
        *slot = runtime;
    }
}

pub fn current() -> Option<Arc<BearerRuntime>> {
    slot().lock().ok()?.clone()
}

pub fn open(bearer: &str, args: &str) -> bool {
    current().is_some_and(|runtime| runtime.open(bearer, args))
}

pub fn packet(bearer: &str, data: &[u8]) -> bool {
    current().is_some_and(|runtime| runtime.packet(bearer, data))
}

pub fn close(bearer: &str) {
    if let Some(runtime) = current() {
        runtime.close(bearer);
    }
    uart_reset(bearer);
}

pub fn status(bearer: &str) -> Value {
    let Some(runtime) = current() else {
        return json!({"bearer": bearer, "runtime": false, "connection": null});
    };
    json!({
        "bearer": bearer,
        "runtime": true,
        "connection": runtime.connection_status(bearer),
    })
}

pub const COC_PACKET_MAX: usize = PACKET;
pub const UART_PACKET_MAX: usize = PACKET;
pub const UART_FRAME_MAX: usize = (PACKET + 1) * 2 + 4;
pub const BEARER_FRAME_MAX: usize = UART_FRAME_MAX;

pub fn is_uart_bearer(bearer: &str) -> bool {
    bearer == "usb" || bearer == "uart"
}

pub fn chunk(bearer: &str, data: &[u8]) -> bool {
    if is_uart_bearer(bearer) {
        uart_chunk(bearer, data)
    } else {
        coc_chunk(bearer, data)
    }
}

/// BLE CoC preserves packet boundaries: one SDU is one opaque QUIC packet.
pub fn coc_packet(packet: &[u8], out: &mut [u8]) -> Option<usize> {
    if packet.is_empty() || packet.len() > COC_PACKET_MAX || out.len() < packet.len() {
        return None;
    }
    out[..packet.len()].copy_from_slice(packet);
    Some(packet.len())
}

pub fn coc_chunk(bearer: &str, packet_bytes: &[u8]) -> bool {
    if bearer.is_empty() || packet_bytes.is_empty() || packet_bytes.len() > COC_PACKET_MAX {
        return false;
    }
    packet(bearer, packet_bytes)
}

struct UartFrameState {
    decoder: uart_codec::codec::Decoder,
}

impl UartFrameState {
    fn new() -> Self {
        Self {
            decoder: uart_codec::codec::Decoder::with_max(UART_PACKET_MAX + 1),
        }
    }
}

#[derive(Default)]
pub struct UartFramer {
    states: Mutex<HashMap<String, UartFrameState>>,
}

impl UartFramer {
    pub fn feed_chunk<F: FnMut(&[u8])>(&self, bearer: &str, chunk: &[u8], mut emit: F) {
        let Ok(mut states) = self.states.lock() else {
            return;
        };
        let state = states
            .entry(bearer.to_owned())
            .or_insert_with(UartFrameState::new);
        if let Ok(records) = state.decoder.push(chunk) {
            for payload in records {
                if let Ok(packet) = uart_codec::decode_packet(&payload) {
                    emit(packet);
                }
            }
        }
    }

    pub fn reset(&self, bearer: &str) {
        if let Ok(mut states) = self.states.lock() {
            states.remove(bearer);
        }
    }
}

static UART_FRAMER: OnceLock<UartFramer> = OnceLock::new();

pub fn uart_framer() -> &'static UartFramer {
    UART_FRAMER.get_or_init(UartFramer::default)
}

pub fn uart_chunk(bearer: &str, chunk: &[u8]) -> bool {
    if bearer.is_empty() || chunk.is_empty() || current().is_none() {
        return false;
    }
    uart_framer().feed_chunk(bearer, chunk, |inner| {
        packet(bearer, inner);
    });
    true
}

pub fn uart_reset(bearer: &str) {
    uart_framer().reset(bearer);
}

pub fn encode_uart_packet(bearer: &str, packet: &[u8], out: &mut [u8]) -> Option<usize> {
    if !is_uart_bearer(bearer) || packet.is_empty() || packet.len() > UART_PACKET_MAX {
        return None;
    }
    let mut encoder = uart_codec::encode_packet(packet).ok()?;
    let used = encoder.write(out);
    encoder.is_finished().then_some(used)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coc_is_one_packet_per_sdu() {
        let mut out = [0_u8; 8];
        let used = coc_packet(&[1, 2, 3], &mut out).unwrap();
        assert_eq!(&out[..used], &[1, 2, 3]);
    }

    #[test]
    fn uart_framer_round_trips_marked_quic_packets() {
        let mut wire = [0_u8; UART_FRAME_MAX];
        let used = encode_uart_packet("usb", &[0x40, 1, 2], &mut wire).unwrap();
        let framer = UartFramer::default();
        let mut sent = Vec::new();
        framer.feed_chunk("usb", &wire[..used / 2], |inner| sent.push(inner.to_vec()));
        assert!(sent.is_empty());
        framer.feed_chunk("usb", &wire[used / 2..used], |inner| {
            sent.push(inner.to_vec())
        });
        assert_eq!(sent, vec![vec![0x40, 1, 2]]);
    }

    struct NoEgress;
    impl BearerEgress for NoEgress {
        fn send_packet(&self, _bearer: &str, _packet: &[u8]) {}
    }

    /// Android as the probe's client reaches a probed node's registered
    /// `probe.handler` over its UDP bearer, and validates the payload.
    #[test]
    fn android_probes_a_registered_handler_over_udp() {
        let server_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_address = server_socket.local_addr().unwrap();
        let client_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let client_address = client_socket.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let udp_link = quic_link::TokioUdpLink::from_std(server_socket).unwrap();
                let cid = ConnectionId::new(1).unwrap();
                let (tx, rx, link_task) =
                    quic_link::spawn_udp_packet_link(udp_link, client_address, cid);
                let (mux, mut acceptor) = TokioMux::spawn(false, TokioMuxConfig::default());
                mux.add_packet_link(tx, rx, 1180, 10);

                let router = crate::android_api::AndroidRouter::new();
                assert!(router.register_stream(
                    crate::android_api::methods::PROBE_HANDLER,
                    crate::android_api::ProbeStreamHandler,
                ));
                let stream =
                    tokio::time::timeout(Duration::from_secs(5), acceptor.accept())
                        .await
                        .expect("probe stream accepted")
                        .expect("stream");
                router.serve_stream(stream, false).await.unwrap();
                // Allow final FIN and ACK packets to flush before tearing down the link task.
                tokio::time::sleep(Duration::from_millis(20)).await;
                mux.close();
                link_task.abort();
            });
        });

        let runtime = tokio::runtime::Runtime::new().unwrap();
        let bearers = BearerRuntime::spawn_with_udp(
            runtime.handle().clone(),
            Arc::new(NoEgress),
            Some(client_socket),
        );
        let destination =
            quic_tools::ProbeDestination::parse(&format!("udp://{server_address}")).unwrap();
        let request = quic_tools::ProbeServiceRequest::new(100_000, 1000);
        let result = runtime
            .block_on(bearers.probe(&destination, request, Duration::from_secs(10)))
            .expect("Android probe");
        server.join().unwrap();
        assert_eq!(result.bytes, 100_000);
        assert!(result.elapsed_us > 0);
        // An unsupported destination is refused, not guessed.
        let mesh = quic_tools::ProbeDestination::parse("mesh://fc00::1").unwrap();
        assert!(runtime
            .block_on(bearers.probe(&mesh, request, Duration::from_secs(1)))
            .is_err());
    }

    #[test]
    fn android_usb_and_ble_packet_channels_and_telemetry_work() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let bearers = BearerRuntime::spawn(runtime.handle().clone(), Arc::new(NoEgress));
        let (assocs, rows) = runtime.block_on(bearers.rows()).unwrap();
        assert!(assocs.is_empty());
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name.as_deref(), Some("usb"));
        assert_eq!(rows[1].name.as_deref(), Some("ble"));

        let telemetry = runtime.block_on(bearers.telemetry()).unwrap();
        assert_eq!(telemetry.live_associations, 0);
        assert_eq!(telemetry.received_packets, 0);
        assert_eq!(telemetry.sent_packets, 0);
    }

    #[test]
    fn non_quic_packets_are_rejected_without_spawning_raw_mux_sessions() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let udp_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_addr = udp_sock.local_addr().unwrap();
        let bearers = BearerRuntime::spawn_with_udp(
            runtime.handle().clone(),
            Arc::new(NoEgress),
            Some(udp_sock),
        );

        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(&[0x00, 1, 2, 3], udp_addr).unwrap();
        sender.send_to(&[0xf4, 1, 6, 2, 2, 0xff], udp_addr).unwrap();
        std::thread::sleep(Duration::from_millis(25));

        assert!(!bearers.inject_now(&[0x00, 1, 2, 3]));
        assert!(!bearers.inject_now(&[0xf4, 1, 6, 2, 2, 0xff]));
        assert!(!bearers.inject_ble(&[0x00, 1, 2, 3]));
        assert!(!bearers.inject_ble(&[0xf4, 1, 6, 2, 2, 0xff]));

        let telemetry = runtime.block_on(bearers.telemetry()).unwrap();
        assert_eq!(telemetry.live_associations, 0);
    }

    struct EchoCborStreamHandler;

    impl crate::android_api::StreamMethodHandler for EchoCborStreamHandler {
        fn serve<'a>(
            &'a self,
            raw_header: &'a [u8],
            stream: &'a mut dyn crate::android_api::AsyncStream,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send + 'a>>
        {
            Box::pin(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let Ok(req) = mesh::cbor::decode_record(raw_header) else {
                    return stream.shutdown().await;
                };
                let mut body = Vec::new();
                stream.read_to_end(&mut body).await?;
                let reply = mesh::wire::response_ok(
                    req.id.unwrap_or_else(|| serde_json::json!(0)),
                    serde_json::json!({
                        "echo": true,
                        "body_len": body.len(),
                    }),
                );
                let mut echoed = b"ack:".to_vec();
                echoed.extend_from_slice(&body);
                mesh::wire::write_cbor_stream_frame(stream, &reply, &echoed)
                    .await
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
                stream.shutdown().await
            })
        }
    }

    const ECHO_STREAM_METHOD: crate::android_api::Method =
        crate::android_api::Method::new(9, "diagnostic", 99, "echo_stream");

    #[derive(Clone, Default)]
    struct WireBridge {
        tx: Arc<Mutex<Option<mpsc::UnboundedSender<(String, Vec<u8>)>>>>,
        captured: Arc<Mutex<Vec<(String, Vec<u8>)>>>,
    }

    impl WireBridge {
        fn snapshot(&self) -> Vec<(String, Vec<u8>)> {
            self.captured.lock().unwrap().clone()
        }

        fn connect(&self, rt: &tokio::runtime::Handle, dst: std::sync::Weak<BearerRuntime>) {
            let (tx, mut rx) = mpsc::unbounded_channel::<(String, Vec<u8>)>();
            *self.tx.lock().unwrap() = Some(tx);
            let uart = UartFramer::default();
            rt.spawn(async move {
                while let Some((bearer, packet)) = rx.recv().await {
                    let Some(target) = dst.upgrade() else {
                        break;
                    };
                    match bearer.as_str() {
                        "usb" | "uart" => {
                            let mut wire = [0_u8; UART_FRAME_MAX];
                            if let Some(used) = encode_uart_packet("usb", &packet, &mut wire) {
                                // Exercise PPP chunked reassembly with 19-byte slices.
                                for chunk in wire[..used].chunks(19) {
                                    uart.feed_chunk("usb", chunk, |pkt| {
                                        let _ = target.inject_usb(pkt);
                                    });
                                }
                            }
                        }
                        "ble" => {
                            let mut sdu = [0_u8; COC_PACKET_MAX];
                            if let Some(used) = coc_packet(&packet, &mut sdu) {
                                let _ = target.inject_ble(&sdu[..used]);
                            }
                        }
                        "now" | "espnow" => {
                            let _ = target.inject_now(&packet);
                        }
                        other => {
                            let _ = target.packet(other, &packet);
                        }
                    }
                }
            });
        }
    }

    impl BearerEgress for WireBridge {
        fn send_packet(&self, bearer: &str, packet: &[u8]) {
            if let Ok(mut log) = self.captured.lock() {
                log.push((bearer.to_owned(), packet.to_vec()));
            }
            if let Ok(guard) = self.tx.lock()
                && let Some(tx) = &*guard
            {
                let _ = tx.send((bearer.to_owned(), packet.to_vec()));
            }
        }
    }

    fn test_server_router() -> Arc<crate::android_api::AndroidRouter> {
        let router = Arc::new(crate::android_api::AndroidRouter::new());
        assert!(router.register_stream(
            crate::android_api::methods::PROBE_HANDLER,
            crate::android_api::ProbeStreamHandler,
        ));
        assert!(router.register_stream(ECHO_STREAM_METHOD, EchoCborStreamHandler));
        router
    }

    #[test]
    fn cbor_stream_framing_is_identical_across_usb_ppp_ble_coc_and_udp_bearers() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let server_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_udp_addr = server_udp.local_addr().unwrap();
        let client_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();

        let client_bridge = Arc::new(WireBridge::default());
        let server_bridge = Arc::new(WireBridge::default());
        let client = BearerRuntime::spawn_with_udp(
            rt.handle().clone(),
            client_bridge.clone(),
            Some(client_udp),
        );
        let server = BearerRuntime::spawn_with_udp(
            rt.handle().clone(),
            server_bridge.clone(),
            Some(server_udp),
        );
        server.configure_server_router(test_server_router());
        client_bridge.connect(rt.handle(), Arc::downgrade(&server));
        server_bridge.connect(rt.handle(), Arc::downgrade(&client));

        let req = mesh::tagged::TaggedRecord {
            component: mesh::tagged::NameOrTag::Tag(9),
            method: mesh::tagged::NameOrTag::Tag(99),
            id: Some(serde_json::json!(404)),
            env: [(mesh::tagged::NameOrTag::Tag(1), serde_json::json!("cbor"))]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        let body = b"\x7e\x7dstream-payload-0123456789\xff\x7e";
        let expected_body = [b"ack:".as_slice(), body.as_slice()].concat();

        let usb_resp = rt
            .block_on(client.request_cbor_with_cids(
                "usb",
                "1",
                None,
                PeerEndpointCids::default(),
                &req,
                body,
            ))
            .unwrap();
        let ble_resp = rt
            .block_on(client.request_cbor_with_cids(
                "ble",
                "1",
                None,
                PeerEndpointCids::default(),
                &req,
                body,
            ))
            .unwrap();
        let udp_resp = rt
            .block_on(client.request_cbor_with_cids(
                "udp",
                &server_udp_addr.to_string(),
                Some(server_udp_addr),
                PeerEndpointCids::default(),
                &req,
                body,
            ))
            .unwrap();

        for resp in [&usb_resp, &ble_resp, &udp_resp] {
            assert_eq!(resp.record.id, Some(serde_json::json!(404)));
            assert_eq!(
                resp.record.result,
                Some(serde_json::json!({"echo": true, "body_len": body.len()}))
            );
            assert_eq!(resp.body, expected_body);
        }
        assert_eq!(usb_resp.raw_header, ble_resp.raw_header);
        assert_eq!(ble_resp.raw_header, udp_resp.raw_header);
    }

    #[test]
    fn three_node_quic2_relay_forwards_cbor_and_probe_across_usb_ppp_and_ble_coc() {
        let rt = tokio::runtime::Runtime::new().unwrap();

        let client_egress = Arc::new(WireBridge::default());
        let relay_egress = Arc::new(WireBridge::default());
        let server_egress = Arc::new(WireBridge::default());

        let client = BearerRuntime::spawn(rt.handle().clone(), client_egress.clone());
        let relay = BearerRuntime::spawn(rt.handle().clone(), relay_egress.clone());
        let server = BearerRuntime::spawn(rt.handle().clone(), server_egress.clone());

        // Distinct Connection IDs per hop:
        // Client (CID=10) --usb(PPP)--> Relay (20 -> 30) --ble(CoC)--> Server (CID=30)
        // Client (CID=10) <--usb(PPP)-- Relay (31 -> 10) <--ble(CoC)-- Server (reply CID=31)
        server.configure_server_router(test_server_router());
        server.configure_server_cids(PeerEndpointCids::new(30, 31).unwrap());
        relay.relay_set_hop(20, 30, "ble", None).unwrap();
        relay.relay_set_hop(31, 10, "usb", None).unwrap();

        // Wire physical links: Client <-> Relay (PPP USB) and Relay <-> Server (BLE CoC).
        client_egress.connect(rt.handle(), Arc::downgrade(&relay));
        server_egress.connect(rt.handle(), Arc::downgrade(&relay));

        // Relay routes "usb" packets back to Client and "ble" packets forward to Server.
        {
            let (tx, mut rx) = mpsc::unbounded_channel::<(String, Vec<u8>)>();
            *relay_egress.tx.lock().unwrap() = Some(tx);
            let client_w = Arc::downgrade(&client);
            let server_w = Arc::downgrade(&server);
            let uart = UartFramer::default();
            rt.handle().spawn(async move {
                while let Some((bearer, packet)) = rx.recv().await {
                    match bearer.as_str() {
                        "usb" => {
                            let Some(c) = client_w.upgrade() else { break };
                            let mut wire = [0_u8; UART_FRAME_MAX];
                            if let Some(used) = encode_uart_packet("usb", &packet, &mut wire) {
                                uart.feed_chunk("usb", &wire[..used], |pkt| {
                                    let _ = c.inject_usb(pkt);
                                });
                            }
                        }
                        "ble" => {
                            let Some(s) = server_w.upgrade() else { break };
                            let mut sdu = [0_u8; COC_PACKET_MAX];
                            if let Some(used) = coc_packet(&packet, &mut sdu) {
                                let _ = s.inject_ble(&sdu[..used]);
                            }
                        }
                        _ => {}
                    }
                }
            });
        }

        let client_cids = PeerEndpointCids::new(10, 20).unwrap();

        // 1. Self-delimiting CBOR stream exchange through relay (`usb` PPP -> `ble` CoC)
        let req = mesh::tagged::TaggedRecord {
            component: mesh::tagged::NameOrTag::Tag(9),
            method: mesh::tagged::NameOrTag::Tag(99),
            id: Some(serde_json::json!(901)),
            ..Default::default()
        };
        let body = b"relay-cbor-body-\x7e\x7d-ok";
        let resp = rt
            .block_on(client.request_cbor_with_cids("usb", "1", None, client_cids, &req, body))
            .unwrap();
        assert_eq!(resp.record.id, Some(serde_json::json!(901)));
        assert_eq!(resp.body, [b"ack:".as_slice(), body.as_slice()].concat());

        // 2. Validated streaming QUIC probe through relay (`usb` PPP -> `ble` CoC)
        let usb_dst = quic_tools::ProbeDestination::parse("usb://1").unwrap();
        for direction in [
            quic_tools::ProbeDirection::Download,
            quic_tools::ProbeDirection::Upload,
            quic_tools::ProbeDirection::Both,
        ] {
            let mut probe_req = quic_tools::ProbeServiceRequest::new(8_192, 512);
            probe_req.direction = direction;
            let result = rt
                .block_on(client.probe_with_cids(
                    &usb_dst,
                    client_cids,
                    probe_req,
                    Duration::from_secs(10),
                ))
                .expect("relayed quic2 probe");
            assert_eq!(
                result.bytes,
                if direction == quic_tools::ProbeDirection::Both {
                    16_384
                } else {
                    8_192
                }
            );
        }

        assert!(relay.relay_forwarded_packets() > 10);
        let (relay_assocs, _) = rt.block_on(relay.rows()).unwrap();
        assert!(
            relay_assocs.is_empty(),
            "relay node must forward opaque QUIC packets without opening endpoint sessions"
        );
    }

    #[test]
    fn multi_bearer_quic_assoc_fails_over_from_udp_to_usb_ppp() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let server_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_udp_addr = server_udp.local_addr().unwrap();
        let client_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let client_udp_addr = client_udp.local_addr().unwrap();

        let client_bridge = Arc::new(WireBridge::default());
        let server_bridge = Arc::new(WireBridge::default());
        let client = BearerRuntime::spawn_with_udp(
            rt.handle().clone(),
            client_bridge.clone(),
            Some(client_udp),
        );
        let server = BearerRuntime::spawn_with_udp(
            rt.handle().clone(),
            server_bridge.clone(),
            Some(server_udp),
        );
        server.configure_server_router(test_server_router());
        client_bridge.connect(rt.handle(), Arc::downgrade(&server));
        server_bridge.connect(rt.handle(), Arc::downgrade(&client));

        let peer_key_str = server_udp_addr.to_string();
        let cids = PeerEndpointCids::default();
        let (mux, session_key) = client
            .open_client_session("udp", &peer_key_str, Some(server_udp_addr), cids, Some(USB_MTU))
            .unwrap();

        let req1 = mesh::tagged::TaggedRecord {
            component: mesh::tagged::NameOrTag::Tag(9),
            method: mesh::tagged::NameOrTag::Tag(99),
            id: Some(serde_json::json!(1)),
            ..Default::default()
        };
        let r1 = rt
            .block_on(BearerRuntime::request_cbor_on_mux(&mux, &req1, b"over-udp"))
            .unwrap();
        assert_eq!(r1.body, b"ack:over-udp");

        // Attach `"usb"` (PPP) as a second physical bearer onto the SAME live client & server `QuicLinkAssoc`.
        client
            .attach_peer_bearer("udp", &peer_key_str, "usb", None, None)
            .unwrap();
        server
            .attach_peer_bearer("udp", &client_udp_addr.to_string(), "usb", None, None)
            .unwrap();

        // Fail UDP on both sides, evacuating the link in-place and forcing failover onto `"usb"` PPP.
        assert!(client.mark_peer_bearer_failed("udp", &peer_key_str, "udp"));
        assert!(server.mark_peer_bearer_failed("udp", &client_udp_addr.to_string(), "udp"));

        let req2 = mesh::tagged::TaggedRecord {
            component: mesh::tagged::NameOrTag::Tag(9),
            method: mesh::tagged::NameOrTag::Tag(99),
            id: Some(serde_json::json!(2)),
            ..Default::default()
        };
        let r2 = rt
            .block_on(BearerRuntime::request_cbor_on_mux(
                &mux,
                &req2,
                b"failover-over-usb-ppp",
            ))
            .unwrap();
        assert_eq!(r2.body, b"ack:failover-over-usb-ppp");

        let probe_req = quic_tools::ProbeServiceRequest::new(8_192, 512);
        let probe_res = rt
            .block_on(BearerRuntime::probe_on_mux(
                &mux,
                probe_req,
                Duration::from_secs(10),
            ))
            .expect("probe continues seamlessly over usb PPP after udp failover");
        assert_eq!(probe_res.bytes, 8_192);

        let (_, rows) = rt.block_on(client.rows()).unwrap();
        let usb_row = rows.iter().find(|r| r.name.as_deref() == Some("usb")).unwrap();
        assert!(usb_row.tx_accepted.unwrap_or(0) > 0);
        assert!(usb_row.rx_packets.unwrap_or(0) > 0);
        client.close_peer_session(&session_key);
    }

    #[test]
    fn initial_handshake_exchanges_vip6_and_runs_cbor_over_udp_usb_and_ble() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let server_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_udp_addr = server_udp.local_addr().unwrap();
        let client_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();

        let client_pub = [0x02u8; PUBLIC_KEY_COMPRESSED_LEN];
        let server_pub = [0x03u8; PUBLIC_KEY_COMPRESSED_LEN];
        let client_secret =
            quic_base::derive_device_secret(b"control-root-secret-0123456789", &client_pub).unwrap();
        let server_secret =
            quic_base::derive_device_secret(b"control-root-secret-0123456789", &server_pub).unwrap();
        let client_send_api_key = quic_base::derive_peer_api_key(&server_secret, &client_pub).unwrap();
        let client_vip6 = quic_base::vip6_from_public_key(&client_pub);
        let server_vip6 = quic_base::vip6_from_public_key(&server_pub);

        let client_bridge = Arc::new(WireBridge::default());
        let server_bridge = Arc::new(WireBridge::default());
        let client = BearerRuntime::spawn_with_udp(
            rt.handle().clone(),
            client_bridge.clone(),
            Some(client_udp),
        );
        let server = BearerRuntime::spawn_with_udp(
            rt.handle().clone(),
            server_bridge.clone(),
            Some(server_udp),
        );
        client.configure_local_identity(client_pub, client_secret);
        server.configure_local_identity(server_pub, server_secret);
        client.configure_default_api_key(client_send_api_key);
        server.configure_server_router(test_server_router());
        client_bridge.connect(rt.handle(), Arc::downgrade(&server));
        server_bridge.connect(rt.handle(), Arc::downgrade(&client));

        let req = mesh::tagged::TaggedRecord {
            component: mesh::tagged::NameOrTag::Tag(9),
            method: mesh::tagged::NameOrTag::Tag(99),
            id: Some(serde_json::json!(701)),
            ..Default::default()
        };

        for (bearer, peer, udp_target, payload) in [
            ("udp", server_udp_addr.to_string(), Some(server_udp_addr), b"handshake-udp".as_slice()),
            ("usb", "1".to_owned(), None, b"handshake-usb-ppp".as_slice()),
            ("ble", "1".to_owned(), None, b"handshake-ble-coc".as_slice()),
        ] {
            let (mux, key) = client
                .open_handshake_client_session(bearer, &peer, udp_target, None, None)
                .unwrap();
            let resp = rt
                .block_on(BearerRuntime::request_cbor_on_mux(&mux, &req, payload))
                .expect("authenticated Initial + encrypted ShortHeader STREAM succeeds");
            let mut expected = b"ack:".to_vec();
            expected.extend_from_slice(payload);
            assert_eq!(resp.body, expected);
            assert!(client.is_session_handshake_complete(&key));
            assert!(client.session_local_cid(&key).is_some_and(|c| c.value() >= 2));
            assert_eq!(client.peer_vip6_for_session(&key), Some(server_vip6));
            assert!(server.active_session_vip6s().contains(&client_vip6));
            client.close_peer_session(&key);
        }

        // ShortHeader packets over ble encrypt with FLAG_PROTECTED (`0x04`) and hide plaintext,
        // while PPP/USB links stay unencrypted (`FLAG_PROTECTED == 0`) even when keyed.
        let mut protected_ble_count = 0usize;
        let mut unencrypted_usb_count = 0usize;
        for bridge in [&client_bridge, &server_bridge] {
            for (wire_bearer, raw) in bridge.snapshot() {
                if is_initial_packet(&raw) {
                    continue;
                }
                match wire_bearer.as_str() {
                    "ble" => {
                        protected_ble_count += 1;
                        assert_eq!(raw[0] & FLAG_PROTECTED, FLAG_PROTECTED);
                        assert!(!raw.windows(b"handshake-".len()).any(|w| w == b"handshake-"));
                    }
                    "usb" => {
                        unencrypted_usb_count += 1;
                        assert_eq!(raw[0] & FLAG_PROTECTED, 0);
                    }
                    other => panic!("unexpected WireBridge bearer {other}"),
                }
            }
        }
        assert!(protected_ble_count >= 2);
        assert!(unencrypted_usb_count >= 2);
    }

    #[test]
    fn prekeyed_short_header_only_session_respects_per_bearer_encryption() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let server_pub = [0x03u8; PUBLIC_KEY_COMPRESSED_LEN];
        let server_secret =
            quic_base::derive_device_secret(b"control-root-secret-0123456789", &server_pub).unwrap();
        let owner_api_key = quic_base::derive_peer_api_key(&server_secret, &[]).unwrap();

        let client_bridge = Arc::new(WireBridge::default());
        let server_bridge = Arc::new(WireBridge::default());
        let client = BearerRuntime::spawn(rt.handle().clone(), client_bridge.clone());
        let server = BearerRuntime::spawn(rt.handle().clone(), server_bridge.clone());
        client.configure_default_api_key(owner_api_key);
        server.configure_local_identity(server_pub, server_secret);
        server.configure_default_api_key(owner_api_key);
        server.configure_server_router(test_server_router());
        client_bridge.connect(rt.handle(), Arc::downgrade(&server));
        server_bridge.connect(rt.handle(), Arc::downgrade(&client));

        let req_usb = mesh::tagged::TaggedRecord {
            component: mesh::tagged::NameOrTag::Tag(9),
            method: mesh::tagged::NameOrTag::Tag(99),
            id: Some(serde_json::json!(702)),
            ..Default::default()
        };
        let usb_body = b"prekeyed-usb-ppp-unencrypted-payload";
        let (usb_mux, usb_key) = client
            .open_client_session("usb", "1", None, PeerEndpointCids::default(), None)
            .unwrap();
        let usb_resp = rt
            .block_on(BearerRuntime::request_cbor_on_mux(&usb_mux, &req_usb, usb_body))
            .expect("pre-keyed usb PPP session stays unencrypted and succeeds");
        let mut usb_expected = b"ack:".to_vec();
        usb_expected.extend_from_slice(usb_body);
        assert_eq!(usb_resp.body, usb_expected);
        client.close_peer_session(&usb_key);

        let req_ble = mesh::tagged::TaggedRecord {
            component: mesh::tagged::NameOrTag::Tag(9),
            method: mesh::tagged::NameOrTag::Tag(99),
            id: Some(serde_json::json!(703)),
            ..Default::default()
        };
        let secret_body = b"prekeyed-esp32-short-only-payload";
        let (ble_mux, ble_key) = client
            .open_client_session("ble", "1", None, PeerEndpointCids::default(), None)
            .unwrap();
        let ble_resp = rt
            .block_on(BearerRuntime::request_cbor_on_mux(&ble_mux, &req_ble, secret_body))
            .expect("pre-keyed encrypted ble ShortHeader-only session succeeds");
        let mut ble_expected = b"ack:".to_vec();
        ble_expected.extend_from_slice(secret_body);
        assert_eq!(ble_resp.body, ble_expected);
        client.close_peer_session(&ble_key);

        let mut usb_count = 0usize;
        let mut ble_count = 0usize;
        for bridge in [&client_bridge, &server_bridge] {
            for (wire_bearer, raw) in bridge.snapshot() {
                assert!(!is_initial_packet(&raw));
                match wire_bearer.as_str() {
                    "usb" => {
                        usb_count += 1;
                        assert_eq!(raw[0] & FLAG_PROTECTED, 0);
                    }
                    "ble" => {
                        ble_count += 1;
                        assert_eq!(raw[0] & FLAG_PROTECTED, FLAG_PROTECTED);
                        assert!(!raw.windows(secret_body.len()).any(|w| w == secret_body));
                    }
                    other => panic!("unexpected WireBridge bearer {other}"),
                }
            }
        }
        assert!(usb_count >= 2);
        assert!(ble_count >= 2);

        // Datagram bearers can also be configured to skip encryption for testing.
        let plain_client_bridge = Arc::new(WireBridge::default());
        let plain_server_bridge = Arc::new(WireBridge::default());
        let plain_client = BearerRuntime::spawn(rt.handle().clone(), plain_client_bridge.clone());
        let plain_server = BearerRuntime::spawn(rt.handle().clone(), plain_server_bridge.clone());
        plain_client.configure_default_api_key(owner_api_key);
        plain_server.configure_local_identity(server_pub, server_secret);
        plain_server.configure_default_api_key(owner_api_key);
        plain_server.configure_server_router(test_server_router());
        plain_client.set_bearer_encryption("ble", false);
        plain_server.set_bearer_encryption("ble", false);
        plain_client_bridge.connect(rt.handle(), Arc::downgrade(&plain_server));
        plain_server_bridge.connect(rt.handle(), Arc::downgrade(&plain_client));

        let (plain_mux, plain_key) = plain_client
            .open_client_session("ble", "1", None, PeerEndpointCids::default(), None)
            .unwrap();
        let plain_resp = rt
            .block_on(BearerRuntime::request_cbor_on_mux(
                &plain_mux,
                &req_ble,
                secret_body,
            ))
            .expect("test-disabled datagram encryption succeeds unencrypted");
        assert_eq!(plain_resp.body, ble_expected);
        plain_client.close_peer_session(&plain_key);

        let plain_wire: Vec<Vec<u8>> = plain_client_bridge
            .snapshot()
            .into_iter()
            .chain(plain_server_bridge.snapshot())
            .map(|(_, p)| p)
            .collect();
        assert!(plain_wire.len() >= 2);
        for raw in plain_wire {
            assert!(!is_initial_packet(&raw));
            assert_eq!(raw[0] & FLAG_PROTECTED, 0);
        }

        let cid = ConnectionId::new(1).unwrap();
        for serial_bearer in ["usb", "uart", "ppp", "serial"] {
            assert!(!link_profile_for_bearer(serial_bearer, cid, None).encrypt);
            assert!(link_profile_for_bearer(serial_bearer, cid, Some(true)).encrypt);
        }
        for radio_bearer in ["udp", "ble", "now"] {
            assert!(link_profile_for_bearer(radio_bearer, cid, None).encrypt);
            assert!(!link_profile_for_bearer(radio_bearer, cid, Some(false)).encrypt);
        }
    }

    #[test]
    fn initial_handshake_rejects_mismatched_api_key() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let client_pub = [0x02u8; PUBLIC_KEY_COMPRESSED_LEN];
        let server_pub = [0x03u8; PUBLIC_KEY_COMPRESSED_LEN];
        let client_secret =
            quic_base::derive_device_secret(b"control-root-secret-0123456789", &client_pub).unwrap();
        let server_secret =
            quic_base::derive_device_secret(b"control-root-secret-0123456789", &server_pub).unwrap();
        let wrong_api_key = [0x99u8; 32];

        let client_bridge = Arc::new(WireBridge::default());
        let server_bridge = Arc::new(WireBridge::default());
        let client = BearerRuntime::spawn(rt.handle().clone(), client_bridge.clone());
        let server = BearerRuntime::spawn(rt.handle().clone(), server_bridge.clone());
        client.configure_local_identity(client_pub, client_secret);
        server.configure_local_identity(server_pub, server_secret);
        client.configure_default_api_key(wrong_api_key);
        server.configure_server_router(test_server_router());
        client_bridge.connect(rt.handle(), Arc::downgrade(&server));
        server_bridge.connect(rt.handle(), Arc::downgrade(&client));

        let (mux, key) = client
            .open_handshake_client_session("usb", "bad-peer", None, None, None)
            .unwrap();
        let req = mesh::tagged::TaggedRecord {
            component: mesh::tagged::NameOrTag::Tag(9),
            method: mesh::tagged::NameOrTag::Tag(99),
            id: Some(serde_json::json!(703)),
            ..Default::default()
        };
        let err = rt.block_on(async {
            tokio::time::timeout(
                Duration::from_millis(250),
                BearerRuntime::request_cbor_on_mux(&mux, &req, b"rejected"),
            )
            .await
        });
        assert!(err.is_err() || err.unwrap().is_err());
        assert!(server.active_session_vip6s().is_empty());
        assert!(!client.is_session_handshake_complete(&key));
        client.close_peer_session(&key);
    }

    #[test]
    fn fresh_client_initial_reconnect_never_collides_with_prior_session() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let server_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server_udp.local_addr().unwrap();
        let client_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();

        let client = BearerRuntime::spawn_with_udp(
            rt.handle().clone(),
            Arc::new(NoEgress),
            Some(client_udp),
        );
        let server = BearerRuntime::spawn_with_udp(
            rt.handle().clone(),
            Arc::new(NoEgress),
            Some(server_udp),
        );
        server.configure_server_router(test_server_router());

        // Hold an active client session #1 while opening and running client session #2 and #3
        // from the exact same peer socket — each gets its own dynamic CID and server session.
        let (mux1, key1) = client
            .open_handshake_client_session("udp", &server_addr.to_string(), Some(server_addr), None, None)
            .unwrap();
        let req = mesh::tagged::TaggedRecord {
            component: mesh::tagged::NameOrTag::Tag(9),
            method: mesh::tagged::NameOrTag::Tag(99),
            id: Some(serde_json::json!(1)),
            ..Default::default()
        };
        let r1 = rt
            .block_on(BearerRuntime::request_cbor_on_mux(&mux1, &req, b"session-one"))
            .unwrap();
        assert_eq!(r1.body, b"ack:session-one");

        for seq in 2..=4 {
            let mut req_i = req.clone();
            req_i.id = Some(serde_json::json!(seq));
            let body = format!("fresh-reconnect-{seq}");
            let r_i = rt
                .block_on(client.request_cbor_handshake(
                    "udp",
                    &server_addr.to_string(),
                    Some(server_addr),
                    &req_i,
                    body.as_bytes(),
                ))
                .expect("fresh Initial session must never collide on pn=1");
            assert_eq!(r_i.body, format!("ack:{body}").as_bytes());
        }

        // Session #1 still works afterwards on its original dynamic CID!
        let r1_after = rt
            .block_on(BearerRuntime::request_cbor_on_mux(&mux1, &req, b"still-alive"))
            .unwrap();
        assert_eq!(r1_after.body, b"ack:still-alive");
        client.close_peer_session(&key1);
    }

    #[test]
    fn server_reboot_emits_stateless_reset_and_client_reconnects_via_initial() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let reset_key_s =
            StatelessResetKey::from_device_secret(b"server-device-secret-0123456789").unwrap();
        let reset_key_c =
            StatelessResetKey::from_device_secret(b"client-device-secret-0123456789").unwrap();

        let server_udp_1 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server_udp_1.local_addr().unwrap();
        let client_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();

        let client = BearerRuntime::spawn_with_udp(
            rt.handle().clone(),
            Arc::new(NoEgress),
            Some(client_udp),
        );
        client.configure_stateless_reset_key(reset_key_c);

        let server_1 = BearerRuntime::spawn_with_udp(
            rt.handle().clone(),
            Arc::new(NoEgress),
            Some(server_udp_1),
        );
        server_1.configure_stateless_reset_key(reset_key_s);
        server_1.configure_server_router(test_server_router());

        let (stale_mux, _stale_key) = client
            .open_handshake_client_session(
                "udp",
                &server_addr.to_string(),
                Some(server_addr),
                None,
                None,
            )
            .unwrap();
        let req = mesh::tagged::TaggedRecord {
            component: mesh::tagged::NameOrTag::Tag(9),
            method: mesh::tagged::NameOrTag::Tag(99),
            id: Some(serde_json::json!(1)),
            ..Default::default()
        };
        let r1 = rt
            .block_on(BearerRuntime::request_cbor_on_mux(&stale_mux, &req, b"before-reboot"))
            .unwrap();
        assert_eq!(r1.body, b"ack:before-reboot");

        // Reboot server on the SAME UDP address and reset key, with all in-memory sessions cleared.
        drop(server_1);
        std::thread::sleep(Duration::from_millis(20));
        let server_udp_2 = std::net::UdpSocket::bind(server_addr).unwrap();
        let server_2 = BearerRuntime::spawn_with_udp(
            rt.handle().clone(),
            Arc::new(NoEgress),
            Some(server_udp_2),
        );
        server_2.configure_stateless_reset_key(reset_key_s);
        server_2.configure_server_router(test_server_router());

        // Sending on the stale client session emits a >= 21 B ShortHeader packet with the old
        // server_cid; server_2 emits StatelessReset -> client tears down stale_mux quickly (<2s)!
        let started = Instant::now();
        let stale_err = rt.block_on(BearerRuntime::request_cbor_on_mux(
            &stale_mux,
            &req,
            b"stale-request-payload-exceeds-min-reset-packet-len",
        ));
        assert!(stale_err.is_err());
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "client should abort promptly on StatelessReset, took {:?}",
            started.elapsed()
        );
        assert!(server_2.stateless_resets_sent() >= 1);
        assert!(client.stateless_resets_received() >= 1);

        // Client immediately reconnects with a fresh Initial handshake and succeeds!
        let r2 = rt
            .block_on(client.request_cbor_handshake(
                "udp",
                &server_addr.to_string(),
                Some(server_addr),
                &req,
                b"after-reboot",
            ))
            .expect("fresh Initial handshake succeeds after server reboot");
        assert_eq!(r2.body, b"ack:after-reboot");
    }
}

/// `probe.start` on Android: run the probe with this node as the client, over
/// its UDP, USB or BLE bearer, and answer with the outcome header.
#[derive(Clone, Copy)]
pub struct ProbeStartHandler;

impl crate::android_api::UnaryHandler for ProbeStartHandler {
    fn call(&self, raw_request: &[u8], timeout_ms: Option<u64>) -> crate::android_api::UnaryReply {
        let raw_request = raw_request.to_vec();
        Box::pin(async move {
            let record = frpc::envelope::decode(&raw_request)?;
            let (id, request) = quic_tools::decode_probe_start_record(record)?;
            let requested = request.peer?;
            // A `mesh://` or bare node identifier is looked up in the discovery
            // inventory (multicast and NAN announces) and probed over UDP.
            let peer = if requested.scheme() == "mesh" {
                let resolved_endpoint: Result<std::net::SocketAddr, String> = {
                    #[cfg(feature = "jni-wrapper")]
                    {
                        crate::mesh_jni::discovered_udp_endpoint(requested.target())
                    }
                    #[cfg(not(feature = "jni-wrapper"))]
                    {
                        Err("discovery is not running".to_owned())
                    }
                };
                match resolved_endpoint.and_then(|address| {
                    quic_tools::ProbeDestination::parse(&format!("udp://{address}"))
                        .ok_or_else(|| "resolved endpoint is not a probe destination".to_owned())
                }) {
                    Ok(resolved) => resolved,
                    Err(error) => {
                        log::warn!(
                            "Android probe lookup of {} failed: {error}",
                            requested.as_str()
                        );
                        let mut response = vec![0u8; 256];
                        let used = quic_tools::encode_probe_result_response(
                            id,
                            request,
                            false,
                            0,
                            0,
                            &mut response,
                        )?;
                        response.truncate(used);
                        return Some(response);
                    }
                }
            } else {
                requested
            };
            let runtime = current();
            let started = Instant::now();
            let timeout =
                Duration::from_millis(quic_tools::probe_timeout_ms(timeout_ms, request.total_bytes()));
            let outcome = match runtime {
                Some(runtime) => runtime.probe(&peer, request, timeout).await,
                None => Err("Android QUIC node is not running".to_owned()),
            };
            let (success, received, elapsed) = match outcome {
                Ok(result) => (true, result.bytes, result.elapsed_us),
                Err(error) => {
                    log::warn!("Android probe to {} failed: {error}", peer.as_str());
                    (
                        false,
                        0,
                        started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64,
                    )
                }
            };
            let mut response = vec![0u8; 256];
            let used = quic_tools::encode_probe_result_response(
                id,
                request,
                success,
                received,
                elapsed,
                &mut response,
            )?;
            response.truncate(used);
            Some(response)
        })
    }
}
