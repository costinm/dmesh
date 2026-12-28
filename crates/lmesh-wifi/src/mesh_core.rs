/// Local mesh announce and discovery
/// Each mesh node will listen for UDP multicast announcements on
/// all interfaces. The announcement includes the public key of the
/// node, the (claimed - untrusted) name.
///
///
use anyhow::{Context, Result};

use p256::SecretKey;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use std::collections::HashMap;
use std::ffi::CStr;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;

use tokio::sync::RwLock;

use tracing::instrument;

const STABLE_WIFI_UDP_PORT: u16 = 3336;

/// Datagrams on the discovery socket that matched neither the common
/// tagged-CBOR announce nor the legacy JSON envelope. Old firmware and
/// Android peers still emit the retired QUIC direct-packet envelope, so this
/// counts steady background traffic; the raw payload is only visible at
/// trace level.
static ANNOUNCE_PARSE_ERRORS: AtomicU64 = AtomicU64::new(0);
static NEXT_ROUTED_PROBE_ID: AtomicU64 = AtomicU64::new(1);
static SERVICE_STARTED: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

/// Record the service start instant once the control plane is up.
pub(crate) fn note_service_started() {
    let _ = SERVICE_STARTED.set(std::time::Instant::now());
}

/// Whole seconds since the service owner started.
pub(crate) fn service_uptime_secs() -> u64 {
    SERVICE_STARTED
        .get()
        .map(|started| started.elapsed().as_secs())
        .unwrap_or(0)
}

/// Total unmatched discovery datagrams since process start.
pub fn announce_parse_errors() -> u64 {
    ANNOUNCE_PARSE_ERRORS.load(Ordering::Relaxed)
}

/// A decoded common announce delivered by a local-link bearer. The callback
/// takes semantic data, never a UDP buffer, so another local owner can merge
/// it into its inventory without coupling the multicast receive loop to a
/// particular Wi-Fi implementation.
type AnnounceObserver = Arc<dyn Fn(SocketAddr, dmesh_discovery::announce::Announce, &[u8]) + Send + Sync>;

/// Optional discovery-only host label. Stable key material remains the
/// identity; this short presentation value will later be superseded by a
/// certificate-backed FQDN.
fn discovery_device_name() -> Option<String> {
    // A configured common setting wins over the machine hostname.  This keeps
    // Linux's signed announce aligned with `settings.get key=name`, while the
    // hostname remains a useful zero-config fallback.
    if let Some(path) = std::env::var_os("DMESH_SETTINGS_FILE") {
        let mut store = crate::settings::FileSettings::new(path, "linux");
        if let Ok(name) = crate::settings::SettingsHandler::new(&mut store).get("name")
            && !name.is_empty()
        {
            return Some(name);
        }
    }
    let name = std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(crate::infra_credentials::system_hostname)?;
    let compact = name
        .chars()
        .filter(|character| character.is_ascii_graphic())
        .take(dmesh_discovery::announce::MAX_DEVICE_NAME)
        .collect::<String>();
    (!compact.is_empty()).then_some(compact)
}

fn discovery_device_domain() -> Option<String> {
    let domain = std::env::var("DMESH_DISCOVERY_DOMAIN").ok()?;
    let domain = domain.trim();
    (!domain.is_empty() && domain.len() <= dmesh_discovery::announce::MAX_DEVICE_DOMAIN)
        .then(|| domain.to_owned())
}

// The Wi-Fi crate owns the radio implementation. Re-export the wire protocol
// here so existing Android/JNI callers keep the established lmesh path.
pub use lmesh_wifi::radio_protocol;
pub mod api;

/// Shared mesh discovery endpoint. Both supervised host services join it.
pub const DISCOVERY_MULTICAST_PORT: u16 = 5227;
pub const DISCOVERY_MULTICAST_IPV4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 250);
pub const DISCOVERY_MULTICAST_IPV6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x5227);
/// Optional display/routing metadata for a LAN that is reachable through more
/// than one local link. Example: `costin=wlan1,br-lan`.
const UDP6_NETWORKS_ENV: &str = "LMESH_UDP6_NETWORKS";


/// Configuration is intentionally only a network label: it never changes a
/// route, bridge, or interface state. It lets the status/API tell callers that
/// (for example) a `wlan1` STA and `br-lan` are both on `costin`.
fn configured_udp6_networks() -> HashMap<String, Vec<String>> {
    let Ok(value) = std::env::var(UDP6_NETWORKS_ENV) else {
        return HashMap::new();
    };
    value
        .split(';')
        .filter_map(|entry| entry.split_once('='))
        .map(|(network, interfaces)| {
            (
                network.trim().to_owned(),
                interfaces
                    .split(',')
                    .map(str::trim)
                    .filter(|interface| !interface.is_empty())
                    .map(str::to_owned)
                    .collect(),
            )
        })
        .filter(|(network, interfaces): &(String, Vec<String>)| {
            !network.is_empty() && !interfaces.is_empty()
        })
        .collect()
}

/// A configured radio name also covers the P2P child interface it owns. This
/// keeps `costin=wlan1,br-lan` stable while a P2P group creates
/// `p2p-wlan1-0` at runtime.
fn network_member_matches(member: &str, interface: &str) -> bool {
    interface == member || interface.starts_with(&format!("p2p-{member}-"))
}

/// Active IPv6 multicast links and their usable addresses. This is status
/// data, rather than a separate interface-management feature.
fn local_udp6_interfaces() -> Vec<serde_json::Value> {
    let configured = configured_udp6_networks();
    let mut interfaces = std::collections::BTreeMap::<String, (u32, Vec<String>)>::new();
    unsafe {
        let mut head = std::ptr::null_mut();
        if libc::getifaddrs(&mut head) != 0 {
            return Vec::new();
        }
        let mut current = head;
        while !current.is_null() {
            let entry = &*current;
            let up = entry.ifa_flags & (libc::IFF_UP as u32) != 0;
            let loopback = entry.ifa_flags & (libc::IFF_LOOPBACK as u32) != 0;
            if up
                && !loopback
                && !entry.ifa_addr.is_null()
                && (*entry.ifa_addr).sa_family as i32 == libc::AF_INET6
            {
                let name = CStr::from_ptr(entry.ifa_name)
                    .to_string_lossy()
                    .into_owned();
                let index = libc::if_nametoindex(entry.ifa_name);
                let address = Ipv6Addr::from(
                    (*(entry.ifa_addr as *const libc::sockaddr_in6))
                        .sin6_addr
                        .s6_addr,
                );
                if index != 0 && !address.is_unspecified() {
                    let row = interfaces
                        .entry(name)
                        .or_insert_with(|| (index, Vec::new()));
                    let address = address.to_string();
                    if !row.1.contains(&address) {
                        row.1.push(address);
                    }
                }
            }
            current = entry.ifa_next;
        }
        libc::freeifaddrs(head);
    }
    interfaces
        .into_iter()
        .map(|(interface, (index, addresses))| {
            let networks = configured
                .iter()
                .filter(|(_, members)| {
                    members
                        .iter()
                        .any(|member| network_member_matches(member, &interface))
                })
                .map(|(network, _)| network.clone())
                .collect::<Vec<_>>();
            let link_local_v6 = addresses
                .iter()
                .find(|address| address.starts_with("fe80:"))
                .cloned();
            serde_json::json!({
                "interface": interface,
                "interface_index": index,
                "addresses": addresses,
                "link_local_v6": link_local_v6,
                "networks": networks,
            })
        })
        .collect()
}

fn common_local_networks() -> serde_json::Value {
    let networks = local_udp6_interfaces()
        .into_iter()
        .map(|interface| {
            serde_json::json!({
                "interface": interface.get("interface").cloned().unwrap_or(serde_json::Value::Null),
                "interface_index": interface.get("interface_index").cloned().unwrap_or(serde_json::Value::Null),
                "addresses": interface.get("addresses").cloned().unwrap_or_else(|| serde_json::json!([])),
                "link_local_v6": interface.get("link_local_v6").cloned().unwrap_or(serde_json::Value::Null),
                "networks": interface.get("networks").cloned().unwrap_or_else(|| serde_json::json!([])),
                "transports": ["udp6"],
            })
        })
        .collect::<Vec<_>>();
    serde_json::json!({"networks": networks})
}

/// Resolve the currently usable link-local address for a configured shared
/// network. The emitted announce carries this address and its UDP port; the
/// receiving side records its own ingress interface/scope separately.
fn local_network_link_local_v6(network: &str) -> Option<[u8; 16]> {
    local_udp6_interfaces().into_iter().find_map(|entry| {
        let belongs = entry
            .get("networks")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|names| names.iter().any(|name| name.as_str() == Some(network)));
        belongs
            .then(|| {
                entry
                    .get("link_local_v6")
                    .and_then(serde_json::Value::as_str)
            })
            .flatten()
            .and_then(|address| address.parse::<Ipv6Addr>().ok())
            .map(|address| address.octets())
    })
}

/// The receiver owns IPv6 link-local scope.  A UDP4 multicast observation has
/// no IPv6 scope of its own, but an authenticated peer may still advertise a
/// UDP6 endpoint.  In that case select one of this node's configured local
/// UDP6 networks; the network label is local configuration, never wire data.
fn configured_udp6_scope_id() -> Option<u32> {
    local_udp6_interfaces().into_iter().find_map(|entry| {
        entry
            .get("networks")
            .and_then(serde_json::Value::as_array)
            .filter(|networks| !networks.is_empty())
            .and_then(|_| entry.get("interface_index"))
            .and_then(serde_json::Value::as_u64)
            .and_then(|index| u32::try_from(index).ok())
    })
}

/// Link-local IPv6 scope IDs are local kernel object IDs, not durable peer
/// facts. A P2P group can disappear and be recreated with a new ID while a
/// discovery observation is still within its TTL. Never offer or select the
/// old ID as a usable QUIC path.
fn udp6_peer_has_scope_in(
    peer: &SocketAddr,
    live_scope_ids: impl IntoIterator<Item = u32>,
) -> bool {
    match peer {
        SocketAddr::V6(address) if address.ip().is_unicast_link_local() => {
            address.scope_id() != 0
                && live_scope_ids
                    .into_iter()
                    .any(|id| id == address.scope_id())
        }
        SocketAddr::V4(_) | SocketAddr::V6(_) => true,
    }
}

fn udp6_peer_has_live_scope(peer: &SocketAddr) -> bool {
    // Keep the decision separate from discovery state: only the local kernel
    // can say whether a receiver-local scope is still usable.
    udp6_peer_has_scope_in(
        peer,
        local_udp6_interfaces().into_iter().filter_map(|interface| {
            interface
                .get("interface_index")
                .and_then(serde_json::Value::as_u64)
                .and_then(|index| u32::try_from(index).ok())
        }),
    )
}

fn require_live_udp6_scope(peer: SocketAddr) -> Result<SocketAddr> {
    if udp6_peer_has_live_scope(&peer) {
        Ok(peer)
    } else {
        anyhow::bail!(
            "IPv6 link-local scope {} is no longer an active receive interface",
            match peer {
                SocketAddr::V6(address) => address.scope_id(),
                SocketAddr::V4(_) => 0,
            }
        );
    }
}

/// Decode the explicit UDP form accepted by the explorer: `[IPv6]:port`,
/// `IPv4:port`, or the same forms without a port (which select the normal
/// DMesh UDP port).  Link-local scope remains receiver-local; use the
/// configured mesh ingress for an unscoped link-local address. A
/// colon-separated MAC is deliberately recognized so the caller receives a
/// precise NOW-not-yet-installed error instead of a misleading
/// unknown-discovery-node result.
fn explicit_udp_endpoint(destination: &str) -> Result<Option<SocketAddr>> {
    dmesh_discovery::endpoint::parse_udp_endpoint(
        destination,
        &dmesh_discovery::endpoint::EndpointDefaults {
            port: STABLE_WIFI_UDP_PORT,
            scope: configured_udp6_scope_id(),
        },
    )
    .map_err(anyhow::Error::from)
}

/// Resolve a normal UDP path from the common semantic discovery inventory.
///
/// The inventory's `identity` is the configured device name (or stable VIP6
/// fallback) and is therefore the public name accepted by the CLI and HTTP
/// stream API.  The announced address is sender data, but the IPv6 scope is
/// deliberately recovered from the local observation's `last_peer`: a sender
/// must never serialize one receiver's interface name or index into its
/// signed announce.
///
/// This is intentionally *not* used by directed `discovery.active`: a check
/// is a test of one supplied address/path, never a best-path node lookup.
fn semantic_inventory_udp_peer(
    inventory: &serde_json::Value,
    destination: &str,
) -> Option<SocketAddr> {
    // A semantic name can have more than one observation while NAN and UDP
    // announcements converge.  NAN deliberately has no data path, so never
    // let a NAN-only candidate hide a later UDP observation for the same
    // name. Select candidates with a receiver-observed UDP6 path. Prefer the
    // signed advertised address/port. A multicast observation supplies the
    // receiver-local scope, but its port is not a normal-UDP fallback:
    // 5227 is receive-only discovery ingress, never a QUIC stream endpoint.
    inventory
        .get("devices")?
        .as_array()?
        .iter()
        .filter(|device| {
            device.get("identity").and_then(serde_json::Value::as_str) == Some(destination)
        })
        .find_map(semantic_inventory_udp_peer_for_device)
}

/// Resolve one semantic inventory entry's receiver-reachable UDP path.
/// Keeping this separate lets association lookup prove that an explicit
/// address names the same device as its public discovery identity.
fn semantic_inventory_udp_peer_for_device(device: &serde_json::Value) -> Option<SocketAddr> {
    let ingress = device
        .get("observations")?
        .as_object()?
        .values()
        .filter_map(|observation| observation.get("last_peer")?.as_str())
        .filter_map(|peer| explicit_udp_endpoint(peer).ok().flatten())
        .find_map(|peer| match peer {
            SocketAddr::V6(peer) if peer.ip().is_unicast_link_local() => Some(peer),
            SocketAddr::V4(_) | SocketAddr::V6(_) => None,
        })?;
    let announce = device.get("announce");
    let address = announce
        .and_then(|announce| announce.get("udp_link_local_v6"))
        .and_then(serde_json::Value::as_str)
        .and_then(|address| address.parse::<Ipv6Addr>().ok())
        .unwrap_or(*ingress.ip());
    // A link-local address is usable only on the link that delivered the
    // packet. A local service can see another local service's multicast
    // announce through a different radio (for example an endpoint on br-lan
    // observed on wlan0). Its advertised address is valid on the sender's
    // link, but the receiving wlan0 scope cannot route it.
    if address.is_unicast_link_local() && address != *ingress.ip() {
        return None;
    }
    let port = announce
        .and_then(|announce| announce.get("udp_port"))
        .and_then(serde_json::Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0 && *port != DISCOVERY_MULTICAST_PORT)
        .unwrap_or(ingress.port());
    if port == DISCOVERY_MULTICAST_PORT {
        return None;
    }
    Some(SocketAddr::V6(std::net::SocketAddrV6::new(
        address,
        port,
        ingress.flowinfo(),
        ingress.scope_id(),
    )))
}


/// The dashboard and report use the same presentation inventory as routing.
/// Hide a stale receiver-local UDP observation rather than turning it into a
/// clickable address that fails with `Network unreachable`.  Other bearers
/// (notably NOW and NAN observations) are not IPv6 routes and remain intact.
fn presentation_radio_devices(radio: &lmesh_wifi::RadioService) -> serde_json::Value {
    let mut inventory = radio.radio_devices();
    let Some(devices) = inventory
        .get_mut("devices")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return inventory;
    };
    for device in devices {
        let Some(observations) = device
            .get_mut("observations")
            .and_then(serde_json::Value::as_object_mut)
        else {
            continue;
        };
        observations.retain(|_, observation| {
            observation
                .get("last_peer")
                .and_then(serde_json::Value::as_str)
                .and_then(|peer| explicit_udp_endpoint(peer).ok().flatten())
                .is_none_or(|peer| udp6_peer_has_live_scope(&peer))
        });
    }
    inventory
}


fn parse_unicast_mac(value: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut parts = value.trim().split(':');
    for octet in &mut mac {
        let part = parts.next()?;
        if part.len() != 2 {
            return None;
        }
        *octet = u8::from_str_radix(part, 16).ok()?;
    }
    (parts.next().is_none() && mac != [0; 6] && mac[0] & 1 == 0).then_some(mac)
}

fn parse_now_destination(value: &str) -> Option<[u8; 6]> {
    quic_tools::ProbeDestination::parse(value)
        .and_then(|destination| destination.espnow_mac())
        // Preserve the existing direct-MAC command form while callers move
        // to the shared URI destination syntax.
        .or_else(|| parse_unicast_mac(value))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MuxEndpoint {
    Tcp(SocketAddr),
    Uds(std::path::PathBuf),
}

/// Default TCP port used when parsing outbound `mux://HOST` / `tcp://HOST` client URIs.
const DEFAULT_MUX_TCP_PORT: u16 = 5229;

/// Parse an explicit `quic-mux` destination (`mux://HOST[:PORT]`, `tcp://HOST[:PORT]`,
/// `mux:///path/to/sock`, `unix:///path/to/sock`, or `uds:///path/to/sock`).
/// TCP endpoints without an explicit port default to `5229`.
pub fn parse_mux_destination(value: &str) -> Result<Option<MuxEndpoint>> {
    let trimmed = value.trim();
    if let Some(path) = trimmed
        .strip_prefix("unix://")
        .or_else(|| trimmed.strip_prefix("uds://"))
    {
        anyhow::ensure!(!path.is_empty(), "empty UDS mux destination");
        return Ok(Some(MuxEndpoint::Uds(std::path::PathBuf::from(path))));
    }
    let Some((scheme, target)) = trimmed.split_once("://") else {
        return Ok(None);
    };
    if !matches!(scheme, "mux" | "tcp") {
        return Ok(None);
    }
    anyhow::ensure!(!target.is_empty(), "empty {scheme}:// mux destination");
    if scheme == "mux" && (target.starts_with('/') || target.starts_with("./")) {
        return Ok(Some(MuxEndpoint::Uds(std::path::PathBuf::from(target))));
    }
    let addr = quic_link::parse_udp_peer(target, DEFAULT_MUX_TCP_PORT)
        .with_context(|| format!("invalid mux TCP endpoint {trimmed:?}"))?;
    Ok(Some(MuxEndpoint::Tcp(require_live_udp6_scope(addr)?)))
}

fn mesh_discovery_key(value: &str) -> Option<String> {
    let destination = quic_tools::ProbeDestination::parse(value)?;
    (destination.scheme() == "mesh").then(|| destination.target().to_owned())
}

fn common_discovery_status(radio: &lmesh_wifi::RadioService) -> serde_json::Value {
    let devices = radio
        .radio_devices()
        .get("devices")
        .and_then(serde_json::Value::as_array)
        .map_or(0, Vec::len);
    serde_json::json!({
        "local_networks": common_local_networks().get("networks").cloned().unwrap_or_else(|| serde_json::json!([])),
        "stats": {"devices": devices},
    })
}

/// NAN supplies discovery/bootstrap only. It is deliberately not a
/// QUIC-lite data bearer and must not be used to model object transfer.
pub fn nan_object_dry_run(_image_size: usize, _mtu: usize) -> serde_json::Value {
    serde_json::json!({
        "ok": false,
        "bearer": "nan-discovery",
        "error": "NAN is discovery/bootstrap only; select UDP, UART, or ESP-NOW/action",
    })
}

/// What this Linux host says about itself in its announce, beyond the identity:
/// its name and domain, its measured radio capabilities (so a pair probe may
/// select it as an endpoint, while the executor still promises never to
/// reconfigure this host as part of the probe), and the UDP endpoint of the
/// configured shared network. The receiver records its own ingress
/// interface/scope; a sender never serializes a receiver's interface.
struct LinuxFacts {
    network: std::sync::Mutex<Option<String>>,
    udp_port: std::sync::atomic::AtomicU16,
    fallback_link_local_v6: std::sync::Mutex<Option<[u8; 16]>>,
}

impl dmesh_discovery::LocalFacts for LinuxFacts {
    fn describe(&self, announce: &mut dmesh_discovery::announce::Announce) {
        if let Some(name) = discovery_device_name() {
            let _ = announce.set_device_name(&name);
        }
        if let Some(domain) = discovery_device_domain() {
            let _ = announce.set_device_domain(&domain);
        }
        let port = self.udp_port.load(Ordering::Relaxed);
        let network = self.network.lock().ok().and_then(|network| network.clone());
        if let Some(network) = network
            && port != 0
            && let Some(address) = local_network_link_local_v6(&network).or_else(|| {
                self.fallback_link_local_v6
                    .lock()
                    .ok()
                    .and_then(|slot| *slot)
            })
        {
            announce.set_udp_port(port);
            announce.set_udp_link_local_v6(address);
        }
        announce.set_probe_descriptor(
            dmesh_discovery::announce::DEVICE_CLASS_HOST,
            dmesh_discovery::announce::PROBE_CAP_NAN
                | dmesh_discovery::announce::PROBE_CAP_NOW
                | dmesh_discovery::announce::PROBE_CAP_STA
                | dmesh_discovery::announce::PROBE_CAP_AP
                | dmesh_discovery::announce::PROBE_CAP_UDP6,
        );
    }
}

/// Link-local discovery: the shared `dmesh-discovery` engine and UDP6/UDP4
/// multicast transport (the same ones Android uses), behind the small surface
/// this service needs. A NAN/NOW observation reaches the same engine through
/// [`LocalDiscovery::engine`].
pub struct LocalDiscovery {
    identity: Arc<dmesh_discovery::P256Identity>,
    facts: Arc<LinuxFacts>,
    engine: Arc<dmesh_discovery::Engine>,
    udp: std::sync::Mutex<Option<Arc<dmesh_discovery::udp::UdpDiscovery>>>,
    /// Optional semantic sink for validated common announces, so the owning
    /// host radio can expose one device inventory across UDP and NAN.
    announce_observer: Arc<RwLock<Option<AnnounceObserver>>>,
    public_key_b64: String,
}

fn load_or_ephemeral_identity(path: Option<&Path>) -> dmesh_discovery::P256Identity {
    let Some(path) = path else {
        tracing::warn!("HOME not set; falling back to ephemeral in-memory node identity key");
        return dmesh_discovery::P256Identity::generate();
    };
    match dmesh_discovery::P256Identity::load_or_generate(path) {
        Ok(identity) => identity,
        Err(error) => {
            tracing::warn!(
                path = %path.display(),
                %error,
                "node identity key unavailable; falling back to ephemeral in-memory key"
            );
            dmesh_discovery::P256Identity::generate()
        }
    }
}

impl LocalDiscovery {
    /// Create the discovery service. With no key, `$HOME/.ssh/key.pem` is
    /// loaded or generated (mode 0600), falling back to an ephemeral in-memory
    /// identity if `HOME` is unset or the key file cannot be accessed.
    #[instrument(skip(key))]
    pub async fn new(key: Option<SecretKey>) -> Result<Self> {
        let identity = Arc::new(match key {
            Some(key) => dmesh_discovery::P256Identity::from_secret(key),
            None => {
                let key_path = std::env::var_os("HOME")
                    .filter(|home| !home.is_empty())
                    .map(|home| PathBuf::from(home).join(".ssh").join("key.pem"));
                load_or_ephemeral_identity(key_path.as_deref())
            }
        });
        let facts = Arc::new(LinuxFacts {
            network: std::sync::Mutex::new(None),
            udp_port: std::sync::atomic::AtomicU16::new(0),
            fallback_link_local_v6: std::sync::Mutex::new(None),
        });
        let engine = Arc::new(dmesh_discovery::Engine::new(identity.clone(), facts.clone()));
        let public_key_b64 = base64_url_encode(identity.public_key());
        Ok(Self {
            identity,
            facts,
            engine,
            udp: std::sync::Mutex::new(None),
            announce_observer: Arc::new(RwLock::new(None)),
            public_key_b64,
        })
    }

    /// Configure the endpoint advertised by this local service. `network` is
    /// the bearer-neutral LAN label (for example `costin`); the current
    /// link-local address is resolved when an announce is emitted.
    pub fn configure_announce_udp6(&mut self, network: impl Into<String>, port: u16) {
        if let Ok(mut label) = self.facts.network.lock() {
            *label = Some(network.into());
        }
        self.facts.udp_port.store(port, Ordering::Relaxed);
    }

    /// Register a fallback IPv6 link-local address for signed announces when
    /// `LMESH_UDP6_NETWORKS` does not resolve one explicitly.
    pub fn set_fallback_link_local_v6(&self, address: Option<Ipv6Addr>) {
        if let Ok(mut slot) = self.facts.fallback_link_local_v6.lock() {
            *slot = address.map(|ip| ip.octets());
        }
    }

    /// Install the local semantic sink for common tagged-CBOR announces: a
    /// host-local integration point, not a network control handler.
    pub async fn set_announce_observer(&self, observer: AnnounceObserver) {
        *self.announce_observer.write().await = Some(observer);
    }

    /// The shared engine, for bearers that feed it (NAN, NOW) and for queries.
    pub fn engine(&self) -> &Arc<dmesh_discovery::Engine> {
        &self.engine
    }

    fn udp(&self) -> Result<Arc<dmesh_discovery::udp::UdpDiscovery>> {
        self.udp
            .lock()
            .map_err(|_| anyhow::anyhow!("discovery transport lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow::anyhow!("UDP discovery is not started"))
    }

    /// Join the shared multicast groups and start receiving.
    #[instrument(skip(self))]
    pub async fn start(&mut self) -> Result<()> {
        // IPv4 is a best-effort compatibility listener; IPv6, scoped per link,
        // is the discovery path.
        let udp = dmesh_discovery::udp::UdpDiscovery::bind_multicast(self.engine.clone())
            .await
            .context("start UDP discovery")?;
        let observer = self.announce_observer.clone();
        let sync_engine = self.engine.clone();
        udp.set_observer(Arc::new(move |sender, bytes, received| {
            use dmesh_discovery::Received;
            match received {
                Received::Announce { is_new, .. } => {
                    maybe_sync_shared_discovery_dir(&sync_engine, *is_new);
                    if let Some(announce) = dmesh_discovery::announce::decode_announce(bytes)
                        && let Ok(observer) = observer.try_read()
                        && let Some(observer) = observer.clone()
                    {
                        observer(sender, announce, bytes);
                    }
                }
                Received::Response { .. } => {
                    maybe_sync_shared_discovery_dir(&sync_engine, true);
                    if let Some(announce) = dmesh_discovery::announce::decode_announce(bytes)
                        && let Ok(observer) = observer.try_read()
                        && let Some(observer) = observer.clone()
                    {
                        observer(sender, announce, bytes);
                    }
                }
                // Datagrams that are not discovery records: steady background
                // traffic from peers still emitting the retired envelope.
                Received::Ignored => {
                    ANNOUNCE_PARSE_ERRORS.fetch_add(1, Ordering::Relaxed);
                }
                Received::Rejected | Received::Request { .. } | Received::Own => {}
            }
        }));
        udp.spawn();
        *self
            .udp
            .lock()
            .map_err(|_| anyhow::anyhow!("discovery transport lock poisoned"))? = Some(udp);
        Ok(())
    }

    /// Announce ourselves on every live IPv6 link (and IPv4, for older peers).
    #[instrument(skip(self))]
    pub async fn announce(&self) -> Result<serde_json::Value> {
        let sent = self.udp()?.announce().await?;
        Ok(serde_json::json!({
            "accepted": sent > 0,
            "transmissions": sent,
            "note": "local socket acceptance only; peer receipt is reported by per-node observed transports",
        }))
    }

    /// Actively ask every peer on every live UDP multicast scope to emit its
    /// current signed `announce.discovery`.
    pub async fn broadcast_request(&self) -> Result<serde_json::Value> {
        let sent = self.udp()?.solicit().await;
        Ok(serde_json::json!({
            "accepted": sent > 0,
            "record": "announce.discovery",
            "mode": "broadcast",
            "transmissions": sent,
        }))
    }

    /// Decode an explicit UDP target for directed discovery (defaulting to discovery port `5227`,
    /// never the QUIC UDP ports `3336`/`3339`).
    fn explicit_discovery_udp_endpoint(destination: &str) -> Result<Option<SocketAddr>> {
        let parsed = dmesh_discovery::endpoint::parse_udp_endpoint(
            destination,
            &dmesh_discovery::endpoint::EndpointDefaults {
                port: DISCOVERY_MULTICAST_PORT,
                scope: configured_udp6_scope_id(),
            },
        )
        .map_err(anyhow::Error::from)?;
        Ok(parsed.map(|mut addr| {
            if matches!(
                addr.port(),
                p if p == STABLE_WIFI_UDP_PORT || p == dmesh_discovery::announce::DEFAULT_ESP_UDP_PORT
            ) {
                addr.set_port(DISCOVERY_MULTICAST_PORT);
            }
            addr
        }))
    }

    /// Send active discovery to one explicit UDP address. The address is the
    /// path under test; this deliberately performs no node lookup or
    /// alternate-path fallback.
    pub async fn directed_request(&self, destination: &str) -> Result<serde_json::Value> {
        let peer = Self::explicit_discovery_udp_endpoint(destination)?
            .ok_or_else(|| anyhow::anyhow!("directed UDP discovery needs udp://HOST"))?;
        let peer = require_live_udp6_scope(peer)?;
        let device = self
            .udp()?
            .directed(peer, std::time::Duration::from_secs(3))
            .await?;
        let announce = device.announce.context("discovery reply carried no announce")?;
        Ok(serde_json::json!({
            "ok": true,
            "record": "announce.discovery",
            "mode": "directed",
            "to": destination,
            "source": peer.to_string(),
            "announce": {
                "device_id": hex_encode(announce.device_id()),
                "device_name": announce.device_name(),
                "uptime_secs": announce.uptime_secs,
                "udp_port": announce.udp_port,
                "udp_link_local_v6": announce.udp_link_local_v6().map(Ipv6Addr::from).map(|address| address.to_string()),
                "authenticated": true,
            },
        }))
    }

    /// Build the compact common presence record used as NAN Publish Service
    /// Info and directed Follow-up data: the same signed record as UDP, with
    /// the 8-byte identity hint as device id so it fits the 24-byte DMesh
    /// Follow-up envelope.
    pub fn nan_announce_service_info(&self, uptime_secs: u64) -> Result<Vec<u8>> {
        let identity_hint = dmesh_discovery::announce::identity_hint(self.identity.public_key())
            .context("missing local public-key identity hint")?;
        let mut device_id = [0; 16];
        device_id[..identity_hint.len()].copy_from_slice(&identity_hint);
        let mut announce = dmesh_discovery::announce::Announce::discovery(
            device_id,
            identity_hint.len() as u8,
            uptime_secs.min(u64::from(u32::MAX)) as u32,
        );
        dmesh_discovery::LocalFacts::describe(self.facts.as_ref(), &mut announce);
        dmesh_discovery::Identity::sign(self.identity.as_ref(), &mut announce)
            .context("sign the NAN Service Info announce")?;
        let mut wire = [0; 384];
        let used = dmesh_discovery::announce::encode(announce, &mut wire)
            .context("Failed to encode compact NAN Service Info announce")?;
        // A directed Follow-up wraps Service Info in the 24-byte DMesh
        // envelope. Keep the shared discovery reply inside that portable
        // bound, rather than accepting an Active-Publish payload which could
        // not be returned to an Android active Subscribe.
        let followup_limit = dmesh_rawnan::NAN_COMMAND_MAX_LEN
            .saturating_sub(dmesh_rawnan::DMESH_NAN_FOLLOWUP_HEADER_LEN);
        if used > followup_limit {
            anyhow::bail!(
                "compact NAN Service Info announce is {used} bytes; Follow-up limit is {followup_limit}"
            );
        }
        Ok(wire[..used].to_vec())
    }

    /// The current signed announce, for unsolicited presence and directed replies.
    pub fn signed_discovery_announce(
        &self,
        _uptime_secs: u64,
    ) -> Result<dmesh_discovery::announce::Announce> {
        self.engine
            .local_announce()
            .context("sign the local announce")
    }

    pub fn public_key_b64(&self) -> &str {
        &self.public_key_b64
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        self.identity.public_key()
    }
}

/// Stable compact identifier used by mesh persistence and the optional BLE
/// launcher extension.
pub fn public_key_sha(public_key: &str) -> String {
    let digest = Sha256::digest(public_key.as_bytes());
    hex_encode(&digest)
}

fn hex_encode(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(data.len() * 2);
    for byte in data {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}



#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method")]
pub enum Request {
    /// Send a mesh payload over the selected radio.
    #[serde(rename = "send")]
    Send {
        #[serde(default)]
        radio: Option<String>,
        #[serde(default)]
        destination: Option<String>,
        payload: String,
    },
    /// Record an explicit steering hint for a peer.
    #[serde(rename = "link.steer")]
    LinkSteer {
        #[serde(default)]
        node: Option<String>,
        #[serde(default)]
        radio: Option<String>,
        #[serde(default)]
        reason: Option<String>,
    },
    /// Send the canonical active discovery request. With no destination it is
    /// broadcast on every enabled medium; `to` names one explicit bearer
    /// address and never triggers best-path or node-name resolution.
    #[serde(rename = "discovery.active")]
    DiscoveryActive {
        #[serde(default)]
        medium: Option<String>,
        #[serde(default)]
        to: Option<String>,
    },
    /// Ask this NAN observer to wake one sleepy ESP into its configured STA
    /// profile. `to` is the observed peer MAC, not an IP route.
    #[serde(rename = "nan.wakeup")]
    NanWakeup { to: String },
    /// Return recent radio/backend message history.
    #[serde(rename = "messages.history")]
    MessagesHistory {
        #[serde(default)]
        keys: Option<String>,
        #[serde(default)]
        limit: Option<usize>,
    },
    #[serde(rename = "wifi.interface.list")]
    WifiInterfaceList,
    #[serde(rename = "wifi.interface.up")]
    WifiInterfaceUp {
        #[serde(default)]
        iface: Option<String>,
    },
    #[serde(rename = "wifi.interface.channel")]
    WifiInterfaceChannel {
        #[serde(default)]
        iface: Option<String>,
        channel: u8,
    },
    /// Common discovery state and this node's local bearer/address projection.
    #[serde(rename = "discovery.status")]
    DiscoveryStatus,
    /// Common NAN cluster and counter projection. Device records are exposed
    /// only through `discovery.nodes`.
    #[serde(rename = "telemetry.nan_status")]
    NanStatus,
    /// Size a NAN object transfer without opening an IP socket or touching a
    /// device. The same envelope is used by data frames and action diagnostics.
    #[serde(rename = "object.nan.dry_run")]
    ObjectNanDryRun {
        image_size: usize,
        #[serde(default)]
        mtu: Option<usize>,
    },
    /// Start an open AP on the shared DMesh channel.
    #[serde(rename = "wifi.ap.start_open")]
    WifiApStartOpen {
        #[serde(default)]
        iface: Option<String>,
        #[serde(default)]
        ssid: Option<String>,
        #[serde(default)]
        channel: Option<u8>,
        #[serde(default)]
        ht40: Option<bool>,
        /// AP timing is a lab/startup property, never an automated test
        /// action. The radio implementation clamps this to 10--1000 TU.
        #[serde(default)]
        beacon_interval_tu: Option<u16>,
    },
    /// Stop AP operation.
    #[serde(rename = "wifi.ap.stop")]
    WifiApStop {
        #[serde(default)]
        iface: Option<String>,
    },
    /// Join an open AP on the shared DMesh channel.
    #[serde(rename = "wifi.sta.join_open")]
    WifiStaJoinOpen {
        #[serde(default)]
        iface: Option<String>,
        ssid: String,
    },
    /// Replace a local transport profile. Adapters apply the settings they
    /// support and ignore the rest; the resulting announced state reports
    /// what became active.
    #[serde(rename = "transport.set")]
    TransportSet {
        /// Device-neutral bearer kind. Linux accepts `nan` with `ap=1` for
        /// the P2P AP-equivalent and retains `sta` for ordinary association.
        #[serde(default, rename = "mode", alias = "kind")]
        kind: Option<TransportKindRequest>,
        #[serde(default)]
        iface: Option<String>,
        #[serde(default)]
        ssid: String,
        #[serde(default)]
        passphrase: Option<String>,
        #[serde(default)]
        bssid: Option<String>,
        #[serde(default)]
        channel: Option<u8>,
        /// NAN discovery-window cadence: `1` is active, `8` is sleepy.
        #[serde(default)]
        nan_dw_interval: Option<u8>,
        /// NOW action receive policy: `0` default/on, `1` on, `2` off.
        #[serde(default)]
        now: Option<u8>,
        /// `transport.set` AP-equivalent request.
        #[serde(default)]
        ap: Option<u8>,
        /// Select the ordinary raw open AP backend for Linux/ESP comparison.
        /// Omitted/zero selects the default P2P WPA2-PSK Group Owner.
        #[serde(default)]
        open: Option<TransportFlagRequest>,
    },
    /// Configure a static IPv4 address for a station test or bootstrap link.
    #[serde(rename = "wifi.sta.configure_ipv4")]
    WifiStaConfigureIpv4 {
        #[serde(default)]
        iface: Option<String>,
        address: String,
        #[serde(default)]
        prefix: Option<u8>,
    },
}

/// The common tagged-CBOR control record uses the compact numeric transport
/// kind.  Keep the historic JSON spelling accepted at the local boundary so
/// existing CLI callers remain compatible.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub enum TransportKindRequest {
    Name(String),
    Tag(u8),
}

impl TransportKindRequest {
    fn as_name(&self) -> Option<&str> {
        match self {
            Self::Name(value) => Some(value.as_str()),
            Self::Tag(1) => Some("sta"),
            Self::Tag(5) => Some("uart"),
            Self::Tag(6) => Some("nan"),
            Self::Tag(_) => None,
        }
    }
}

/// Catalogued boolean fields are encoded as CBOR booleans, while historic
/// JSONL callers used `0`/`1`.  Preserve both projections at the service edge.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub enum TransportFlagRequest {
    Boolean(bool),
    Tag(u8),
}

impl TransportFlagRequest {
    fn is_enabled(&self) -> bool {
        matches!(self, Self::Boolean(true) | Self::Tag(1))
    }
}

pub struct LmeshService {
    discovery: Arc<LocalDiscovery>,
    /// Optional embedded Wi-Fi instance. It is constructed through the same
    /// reusable library object as the standalone lmesh-wifi launcher, but an
    /// empty `LMESH_INTERFACES` makes this process UDP-only. When non-empty,
    /// this process owns only the explicitly named interfaces.
    wifi_service: lmesh_wifi::WifiService,
    radio: lmesh_wifi::RadioService,
    wifi: lmesh_wifi::WifiNetd,
    now_mux: std::sync::Mutex<Option<quic_mux::TokioMux>>,
    now_peer: std::sync::Mutex<Option<Arc<AtomicU64>>>,
}

/// Convert the compact DMesh tagged response into the schema-neutral mesh
/// response envelope used by HTTP, SSH, and Android's private Rust bridge.
///
/// A DMesh response retains numeric component and method fields so a bounded
/// ESP/UART caller can correlate it without a catalog.  In the generic mesh
/// envelope, responses intentionally have empty component/method fields; a
/// result plus a method would instead be an invalid request.  This adapter is
/// at the mesh API boundary, never in a bearer: UDP, NOW, and UART all receive
/// the same DMesh response and use this one conversion before it reaches an
/// HTTP/SSH caller.
fn decode_stream_response(response: &[u8]) -> Result<mesh::tagged::TaggedRecord> {
    if let Ok(record) = mesh::cbor::decode_record(response) {
        return Ok(record);
    }
    let record = frpc::envelope::decode(response)
        .ok_or_else(|| anyhow::anyhow!("decode DMesh tagged stream response"))?;
    let id = record
        .id
        .ok_or_else(|| anyhow::anyhow!("DMesh tagged stream response lacks id"))?;
    let (key, value) = match (record.result, record.error) {
        (Some(result), None) => (6, result),
        (None, Some(error)) => (7, error),
        _ => anyhow::bail!("DMesh tagged stream response lacks one terminal result or error"),
    };
    let mut wire = vec![0u8; response.len().saturating_add(24)];
    let mut encoder = fval::wire::Encoder::from_slice(&mut wire);
    encoder
        .begin_tagged()
        .map_err(|_| anyhow::anyhow!("encode mesh response map"))?;
    encoder
        .uint(1)
        .map_err(|_| anyhow::anyhow!("encode mesh response component"))?;
    encoder
        .bytes(b"")
        .map_err(|_| anyhow::anyhow!("encode empty mesh component"))?;
    encoder
        .uint(2)
        .map_err(|_| anyhow::anyhow!("encode mesh response method"))?;
    encoder
        .bytes(b"")
        .map_err(|_| anyhow::anyhow!("encode empty mesh method"))?;
    encoder
        .uint(3)
        .map_err(|_| anyhow::anyhow!("encode mesh response id"))?;
    encoder
        .uint(id)
        .map_err(|_| anyhow::anyhow!("encode mesh response id value"))?;
    encoder
        .uint(key)
        .map_err(|_| anyhow::anyhow!("encode mesh response terminal key"))?;
    encoder
        .encoded_value(value)
        .map_err(|_| anyhow::anyhow!("encode mesh response terminal value"))?;
    encoder
        .end()
        .map_err(|_| anyhow::anyhow!("close mesh response map"))?;
    let used = encoder.len();
    drop(encoder);
    mesh::cbor::decode_record(&wire[..used])
        .context("decode normalized DMesh tagged stream response")
}

/// Execute one UDP request with the public node/stream API. The UDP bearer
/// owns its socket and peer table; application code only supplies the peer
/// selected from discovery and the stream payload.
async fn request_udp_stream(
    peer: SocketAddr,
    payload: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    match run_udp_stream(peer, payload, None, timeout).await? {
        StreamReply::Record(record) => Ok(record),
        StreamReply::Probe(_) => unreachable!("record request"),
    }
}

enum StreamReply {
    Record(Vec<u8>),
    Probe(quic_tools::probe::ProbeResult),
}

async fn stream_exchange_mux(
    mux: &quic_mux::TokioMux,
    payload: &[u8],
    probe: Option<quic_tools::ProbeServiceRequest>,
) -> Result<StreamReply> {
    Ok(match probe {
        Some(request) => StreamReply::Probe(
            quic_tools::probe_mux(mux, payload, request)
                .await
                .context("run probe over quic-mux")?
                .transfer,
        ),
        None => {
            let mut stream = mux
                .open_bidi()
                .await
                .context("open quic-mux request stream")?;
            StreamReply::Record(
                quic_tools::exchange(&mut stream, &[payload])
                    .await
                    .context("exchange request over quic-mux")?,
            )
        }
    })
}

/// Execute one request record over an established [`quic_mux::TokioMux`] session.
pub async fn request_mux_stream_on(
    mux: &quic_mux::TokioMux,
    payload: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    match tokio::time::timeout(timeout, stream_exchange_mux(mux, payload, None))
        .await
        .context("quic-mux stream request timed out")??
    {
        StreamReply::Record(record) => Ok(record),
        StreamReply::Probe(_) => unreachable!("record request"),
    }
}

/// Execute one request record against a `quic-mux` TCP or UDS endpoint.
pub async fn request_mux_stream(
    endpoint: MuxEndpoint,
    payload: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    match run_mux_stream(endpoint, payload, None, timeout).await? {
        StreamReply::Record(record) => Ok(record),
        StreamReply::Probe(_) => unreachable!("record request"),
    }
}

async fn run_mux_stream(
    endpoint: MuxEndpoint,
    payload: &[u8],
    probe: Option<quic_tools::ProbeServiceRequest>,
    timeout: Duration,
) -> Result<StreamReply> {
    tokio::time::timeout(timeout, async {
        let (mux, _acceptor) = match endpoint {
            MuxEndpoint::Tcp(peer) => {
                let stream = tokio::net::TcpStream::connect(peer)
                    .await
                    .with_context(|| format!("connect quic-mux TCP peer {peer}"))?;
                let _ = stream.set_nodelay(true);
                quic_mux::TokioMux::client(stream, quic_mux::TokioMuxConfig::default())
            }
            MuxEndpoint::Uds(path) => {
                let stream = tokio::net::UnixStream::connect(&path)
                    .await
                    .with_context(|| format!("connect quic-mux UDS {}", path.display()))?;
                quic_mux::TokioMux::client(stream, quic_mux::TokioMuxConfig::default())
            }
        };
        let result = stream_exchange_mux(&mux, payload, probe).await;
        mux.close();
        result
    })
    .await
    .context("quic-mux stream request timed out")?
}

/// Serve one `quic-mux` byte-stream connection (`TcpStream` or `UnixStream`), dispatching
/// peer-opened [`quic_mux::MuxStream`]s through `handler`.
pub use crate::mesh_runtime::serve_mux_connection;

async fn run_udp_stream(
    peer: SocketAddr,
    payload: &[u8],
    probe: Option<quic_tools::ProbeServiceRequest>,
    timeout: Duration,
) -> Result<StreamReply> {
    let payload = payload.to_vec();
    let (result_tx, result_rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("lmesh-quic-client".to_owned())
        .spawn(move || {
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(anyhow::Error::from)
                .and_then(|runtime| {
                    runtime.block_on(request_udp_stream_local(peer, &payload, probe, timeout))
                });
            let _ = result_tx.send(result);
        })?;
    result_rx.await.context("UDP QUIC client stopped")?
}

async fn request_udp_stream_local(
    peer: SocketAddr,
    payload: &[u8],
    probe: Option<quic_tools::ProbeServiceRequest>,
    timeout: Duration,
) -> Result<StreamReply> {
    let bind = quic_link::wildcard_bind(peer, 0);
    let udp_link = quic_link::TokioUdpLink::bind(bind)
        .await
        .context("bind outbound UDP link")?;
    let peer_cid = quic_link::ConnectionId::new(1).expect("non-zero CID");
    let profile = quic_link::LinkProfile::udp_datagram(
        1,
        frpc::pool::DEFAULT_MAX_PAYLOAD,
        peer_cid,
    );
    let mut driver = quic_link::TokioAssocDriver::new(quic_link::AssocConfig::default(), 64);
    driver.add_udp_link(quic_link::LinkId(1), udp_link, peer, profile);
    let (tx, rx, driver_task) = driver.spawn();
    let (mux, _acceptor) = quic_mux::TokioMux::spawn(true, quic_mux::TokioMuxConfig::default());
    mux.add_packet_link(tx, rx, frpc::pool::DEFAULT_MAX_PAYLOAD, 10);
    let result = tokio::time::timeout(timeout, stream_exchange_mux(&mux, payload, probe))
        .await
        .context("UDP stream request timed out")?;
    driver_task.abort();
    result
}

/// Open a request stream through the running node's registered NOW mux.
async fn request_now_stream(
    mux: quic_mux::TokioMux,
    _peer: [u8; 6],
    payload: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    match run_now_stream(mux, _peer, payload, None, timeout).await? {
        StreamReply::Record(record) => Ok(record),
        StreamReply::Probe(_) => unreachable!("record request"),
    }
}

async fn run_now_stream(
    mux: quic_mux::TokioMux,
    _peer: [u8; 6],
    payload: &[u8],
    probe: Option<quic_tools::ProbeServiceRequest>,
    timeout: Duration,
) -> Result<StreamReply> {
    tokio::time::timeout(timeout, stream_exchange_mux(&mux, payload, probe))
        .await
        .context("ESP-NOW QUIC stream request timed out")?
}

impl LmeshService {
    pub fn set_espnow_ingress(&self, ingress: Arc<dyn crate::espnow_bearer::EspNowIngress>) {
        self.radio.set_espnow_ingress(ingress);
    }
    /// Create a service around an initialized discovery instance.
    pub fn new(discovery: Arc<LocalDiscovery>) -> Self {
        let wifi_service = lmesh_wifi::WifiService::from_environment_with_discovery_log(
            "/run/mesh/lmesh/discovery.jsonl",
        );
        let radio = wifi_service.radio().clone();
        let wifi = wifi_service.netd().clone();
        // What the NAN/NOW monitor admits also goes to the shared discovery
        // engine, so one inventory serves every bearer. UDP announces already
        // reach the engine through its own receive path.
        let engine = discovery.engine().clone();
        radio.set_announce_sink(Arc::new(move |source, peer, announce, payload| {
            use dmesh_discovery::discovery::DiscoveryPacketKind;
            let (bearer, kind) = match source {
                "udp_multicast" => return,
                source if source.starts_with("nan") => ("nan", DiscoveryPacketKind::ActivePublish),
                "espnow" | "raw_action" | "now" => ("now", DiscoveryPacketKind::Other),
                other => (other, DiscoveryPacketKind::Other),
            };
            let res = engine.observe_announce(
                &dmesh_discovery::Carrier::radio(bearer, peer, kind),
                announce,
                payload,
            );
            if matches!(res, dmesh_discovery::Received::Announce { .. }) {
                let force = matches!(
                    res,
                    dmesh_discovery::Received::Announce { is_new: true, .. }
                );
                maybe_sync_shared_discovery_dir(&engine, force);
            }
        }));
        // Construction is deliberately radio-neutral. A lmesh restart must
        // not retune, create a monitor, or change link state; each
        // transport/AP operation owns its own explicit transition.
        Self {
            discovery,
            wifi_service,
            radio,
            wifi,
            now_mux: std::sync::Mutex::new(None),
            now_peer: std::sync::Mutex::new(None),
        }
    }

    /// Attach the shared ESP-NOW mux path for directed MAC routes.
    pub fn set_now_mux(&self, mux: quic_mux::TokioMux) {
        *self
            .now_mux
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(mux);
    }

    /// Attach the shared atomic target-peer MAC slot for outbound ESP-NOW frames.
    pub fn set_now_peer(&self, peer: Arc<AtomicU64>) {
        *self
            .now_peer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(peer);
    }

    fn set_active_now_peer(&self, peer: [u8; 6]) {
        let encoded = dmesh_rawnan::linux::espnow_bearer::peer_address(peer).get();
        if let Some(slot) = self
            .now_peer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            slot.store(encoded, Ordering::Relaxed);
        }
    }

    /// Run a probe with this node as the client: call the probed node's
    /// registered `probe.handler` handler and validate the payload that follows
    /// its response header. `destination` is a probe destination URI or a bare
    /// mesh node identifier.
    pub async fn probe_exchange(
        &self,
        destination: &str,
        request: quic_tools::ProbeServiceRequest,
        timeout: Duration,
    ) -> Result<quic_tools::probe::ProbeResult> {
        let id = NEXT_ROUTED_PROBE_ID.fetch_add(1, Ordering::Relaxed).max(1);
        let mut wire = [0; quic_tools::PROBE_REQUEST_MAX];
        let mut request = request;
        request.peer = None;
        let used = quic_tools::encode_probe_handler_request(request, id, &mut wire)
            .context("encode routed QUIC probe request")?;
        let response = self
            .request_probe_stream(destination, &wire[..used], request, timeout)
            .await?;
        match response {
            StreamReply::Probe(result) => Ok(result),
            StreamReply::Record(_) => unreachable!("probe request"),
        }
    }

    async fn request_probe_stream(
        &self,
        destination: &str,
        request: &[u8],
        probe: quic_tools::ProbeServiceRequest,
        timeout: Duration,
    ) -> Result<StreamReply> {
        if let Some(endpoint) = parse_mux_destination(destination)? {
            return run_mux_stream(endpoint, request, Some(probe), timeout).await;
        }
        if let Some(peer) = parse_now_destination(destination) {
            self.require_owned_wifi_for_now()?;
            self.set_active_now_peer(peer);
            let mux = self
                .now_mux
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
                .context("ESP-NOW bearer is not attached to the QUIC mux")?;
            run_now_stream(mux, peer, request, Some(probe), timeout).await
        } else {
            let peer = self.resolve_udp_peer(destination).await?;
            run_udp_stream(peer, request, Some(probe), timeout).await
        }
    }

    /// Start the optional lmesh lab AP. lmesh-wifi remains the normal 100-TU
    /// infrastructure AP; this independently owned AP defaults to 500 TU.
    pub fn start_default_open_ap(
        &self,
        iface: String,
        channel: u8,
        beacon_interval_tu: u16,
    ) -> serde_json::Value {
        if let Err(error) = self.wifi.authorize(lmesh_wifi::Operation::Ap, &iface) {
            return serde_json::json!({"error": error.to_string()});
        }
        serde_json::json!({"response": self.radio.wifi_ap_start_open_on_child(
            Some(iface),
            None,
            Some(channel),
            Some(false),
            beacon_interval_tu,
        )})
    }

    /// Attach the experimental raw-NAN receiver to this service's permanent
    /// monitor fixture when this process owns a Wi-Fi interface.
    pub fn start_default_rawnan(&self) -> serde_json::Value {
        self.wifi_service.start_canary_rawnan(None)
    }

    /// Refresh lmesh's always-on active NAN Publish descriptor with the same
    /// compact CBOR announce used by other bearer discovery. The radio adapter
    /// queues it for an observed DW; this method never starts/stops a host
    /// interface or sends immediately.
    pub fn refresh_active_nan_publish(&self, uptime_secs: u64) -> Result<serde_json::Value> {
        let service_info = self.discovery.nan_announce_service_info(uptime_secs)?;
        self.radio
            .rawnan_active_publish_configure(true, &service_info)
    }

    /// Prepare the AP-off, fixed-channel monitor fixture before raw-NAN/NOW
    /// listeners attach.  The caller owns this startup transition.
    pub fn prepare_default_rawnan_monitor(&self, channel: u8) -> serde_json::Value {
        self.wifi_service
            .prepare_canary_rawnan_monitor(None, Some(channel))
    }

    /// Prepare the shared NAN+NOW monitor without disturbing the optional AP
    /// which is the channel anchor for this lmesh startup personality.
    pub fn prepare_default_ap_rawnan_monitor(&self, channel: u8) -> serde_json::Value {
        self.radio
            .prepare_ap_raw_monitor_fixture(None, Some(channel))
    }

    /// Default Linux radio personality: a channel-6 P2P GO plus the shared
    /// NAN/NOW monitor fixture. `LMESH_AP_BACKEND=open` retains the explicit
    /// pure-Rust AP fallback when the driver or supplicant lacks P2P.
    pub fn start_default_p2p_go(&self, channel: u8) -> serde_json::Value {
        self.wifi_service.start_p2p_go_with_rawnan(None, channel)
    }

    /// Reconcile this process's owned Wi-Fi interface through the same shared
    /// bounded recovery policy used by the standalone lmesh-wifi launcher.
    pub fn reconcile_wifi_health(&self) -> serde_json::Value {
        self.wifi_service.reconcile_stable_health()
    }

    /// Snapshot this service's allowlisted interfaces for the shared link
    /// watcher before it moves into its blocking netlink receive loop.
    pub fn wifi_owned_interfaces(&self) -> lmesh_wifi::InterfaceSet {
        self.wifi.owned_interfaces().clone()
    }

    /// Associate the owned interface with an open AP after the common NAN/NOW
    /// monitor fixture has been prepared.
    pub fn start_default_open_sta(&self, ssid: String) -> serde_json::Value {
        match self.owned_wifi_iface(None, lmesh_wifi::Operation::Sta) {
            Ok(iface) => self.radio.wifi_sta_join_open(Some(iface), ssid, None, None),
            Err(error) => serde_json::json!({"ok": false, "error": error}),
        }
    }

    fn owned_wifi_iface(
        &self,
        iface: Option<String>,
        operation: lmesh_wifi::Operation,
    ) -> std::result::Result<String, String> {
        let iface = iface
            .or_else(lmesh_wifi::default_interface)
            .ok_or_else(|| "LMESH_INTERFACES must name an owned Wi-Fi interface".to_owned())?;
        self.wifi
            .authorize(operation, &iface)
            .map_err(|error| error.to_string())?;
        Ok(iface)
    }

    /// Return the local public key used for announcements.
    /// The shared discovery engine: the one device inventory.
    pub fn discovery_engine(&self) -> &Arc<dmesh_discovery::Engine> {
        self.discovery.engine()
    }

    pub fn public_key_b64(&self) -> &str {
        self.discovery.public_key_b64()
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        self.discovery.public_key_bytes()
    }

    /// Merge an already validated multicast observation with the host radio's
    /// bounded device inventory. This uses the same change-only log policy as
    /// raw NAN observations; it neither starts an object transfer nor exposes
    /// an unauthenticated remote mutation surface. In particular, a Recovery
    /// announce remains passive while automatic flashing is disabled.
    pub fn observe_multicast_announce(
        &self,
        peer: SocketAddr,
        announce: dmesh_discovery::announce::Announce,
        packet: &[u8],
    ) {
        self.radio
            .observe_discovered_announce("udp_multicast", peer.to_string(), None, announce, packet);
    }

    async fn resolve_udp_peer(&self, destination: &str) -> Result<SocketAddr> {
        if let Some(peer) = explicit_udp_endpoint(destination)? {
            return require_live_udp6_scope(peer);
        }
        let discovery_key = mesh_discovery_key(destination);
        let target = discovery_key.as_deref().unwrap_or(destination);
        // The service's own default port, for a peer that advertises none (an
        // ESP uses its raw UDP6 listener port).
        let default_port = std::env::var("LMESH_OBJECT_SERVER_PORT")
            .ok()
            .and_then(|value| value.parse::<u16>().ok())
            .unwrap_or(STABLE_WIFI_UDP_PORT);
        match self.discovery.engine().resolve_udp_in(
            target,
            default_port,
            configured_udp6_scope_id(),
        ) {
            Ok(peer) => require_live_udp6_scope(peer),
            Err(dmesh_discovery::NoRoute::NotDiscovered) => {
                // Not seen over UDP: the radio inventory may still know it.
                semantic_inventory_udp_peer(&presentation_radio_devices(&self.radio), destination)
                    .ok_or_else(|| {
                        anyhow::anyhow!("unsupported/no_quic_route: destination is not discovered")
                    })
            }
            Err(error) => Err(anyhow::Error::from(error)),
        }
    }

    /// A host without an owned Wi-Fi interface cannot route a NOW request.
    fn require_owned_wifi_for_now(&self) -> Result<()> {
        if self.wifi_owned_interfaces().names().is_empty() {
            anyhow::bail!("unsupported/no_quic_route: lmesh has no owned Wi-Fi interface for NOW");
        }
        Ok(())
    }

    /// Send a complete tagged-CBOR request over a normal QUIC stream.  A
    /// signed discovery key selects its retained endpoint.  An explicit UDP
    /// endpoint is also valid for an unsigned/foreign discovered device; it
    /// is intentionally labelled unverified by the explorer and remains
    /// subject to the normal invocation policy. A colon-separated MAC uses
    /// the normal QUIC stream through the bounded raw NOW action adapter.
    pub async fn forward_tagged_record(
        &self,
        destination: &str,
        record: &[u8],
    ) -> Result<mesh::tagged::TaggedRecord> {
        self.forward_tagged_record_with_timeout(destination, record, Duration::from_secs(10))
            .await
    }

    pub(crate) async fn forward_tagged_record_with_timeout(
        &self,
        destination: &str,
        record: &[u8],
        timeout: Duration,
    ) -> Result<mesh::tagged::TaggedRecord> {
        let reply = self.forward_wire(destination, record, timeout).await?;
        decode_stream_response(&reply)
    }

    pub(crate) async fn forward_wire(
        &self,
        destination: &str,
        record: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        if destination.starts_with("uart://") {
            return mesh_uart::forward_raw_cbor_over_uart(destination, record, None, timeout).await;
        }
        if let Some(endpoint) = parse_mux_destination(destination)? {
            return request_mux_stream(endpoint, record, timeout).await;
        }
        if let Some(peer) = parse_now_destination(destination) {
            self.require_owned_wifi_for_now()?;
            self.set_active_now_peer(peer);
            let mux = self
                .now_mux
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
                .context(
                    "unsupported/no_quic_route: ESP-NOW bearer is not attached to the QUIC mux",
                )?;
            return request_now_stream(mux, peer, record, timeout).await;
        }
        let peer = self.resolve_udp_peer(destination).await?;
        request_udp_stream(peer, record, timeout).await
    }

    /// `telemetry.now`: the monitor events this process retains, as the
    /// documented ESP-NOW counters it can supply (`rx_dispatched`, `rx_accepted`
    /// = action frames seen, `rx_rejected` = dispatch errors). Counters Linux does
    /// not keep are omitted.
    pub fn telemetry_now(&self) -> std::result::Result<TelemetryNowResponse, String> {
        let iface = self
            .owned_wifi_iface(None, lmesh_wifi::Operation::Nan)
            .map_err(|error| error.to_string())?;
        let counts = self.radio.now_counts(Some(iface));
        Ok(TelemetryNowResponse {
            rx_dispatched: Some(counts.dispatch),
            rx_accepted: Some(counts.action_seen),
            rx_rejected: Some(counts.dispatch_errors),
            ..Default::default()
        })
    }

    /// `telemetry.nan`: the beacons the raw-NAN monitor captured.
    pub fn telemetry_nan(&self) -> std::result::Result<TelemetryNanResponse, String> {
        self.owned_wifi_iface(None, lmesh_wifi::Operation::Nan)
            .map_err(|error| error.to_string())?;
        Ok(TelemetryNanResponse {
            beacons: Some(self.radio.nan_beacons()),
            ..Default::default()
        })
    }

    /// `telemetry.udp6`: discovery datagrams that failed validation.
    pub fn telemetry_udp6(&self) -> std::result::Result<TelemetryUdp6Response, String> {
        Ok(TelemetryUdp6Response {
            rx_invalid: Some(announce_parse_errors()),
            ..Default::default()
        })
    }

    /// `telemetry.wifi_link`: one row per AP station, in `links`. A row is the
    /// same field set as the top-level record, keyed by tag; its `peer_mac` is a
    /// byte string (the `_hex` key suffix makes the encoder write bytes).
    pub fn telemetry_wifi_link(&self) -> std::result::Result<TelemetryWifiLinkResponse, String> {
        let stations = self
            .radio
            .wifi_link_stations(None)
            .map_err(|error| format!("{error:#}"))?;
        let rows = stations
            .iter()
            .map(crate::rpc_router::WifiLink::from)
            .collect();
        Ok(TelemetryWifiLinkResponse {
            links: Some(rows),
            ..Default::default()
        })
    }

    /// `telemetry.quic`: aggregate QUIC counters of this node's associations.
    pub async fn telemetry_quic(&self) -> std::result::Result<TelemetryQuicResponse, String> {
        let has_mux = self
            .now_mux
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some();
        if has_mux {
            Ok(TelemetryQuicResponse::default())
        } else {
            Err("the QUIC mux is not running".to_owned())
        }
    }

    /// `telemetry.quic_associations`: one row per live association.
    pub async fn telemetry_quic_associations(
        &self,
    ) -> std::result::Result<crate::rpc_router::TelemetryQuicAssociationsResponse, String>
    {
        let has_mux = self
            .now_mux
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some();
        if has_mux {
            Ok(crate::rpc_router::TelemetryQuicAssociationsResponse {
                associations: Some(Vec::new()),
            })
        } else {
            Err("the QUIC mux is not running".to_owned())
        }
    }

    /// `telemetry.bearers`: one row per bearer the node runs.
    pub async fn telemetry_bearers(
        &self,
    ) -> std::result::Result<crate::rpc_router::TelemetryBearersResponse, String> {
        let has_mux = self
            .now_mux
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some();
        if has_mux {
            Ok(crate::rpc_router::TelemetryBearersResponse {
                bearers: Some(Vec::new()),
            })
        } else {
            Err("the QUIC mux is not running".to_owned())
        }
    }

    /// `telemetry.memory`: the resident size of this process.
    pub fn telemetry_memory(&self) -> std::result::Result<TelemetryMemoryResponse, String> {
        Ok(TelemetryMemoryResponse {
            process_rss_bytes: Some(dmesh_discovery::process_rss_bytes()?),
            ..Default::default()
        })
    }

    /// Handle a single JSON-lines request.
    pub async fn handle_request(&self, request: Request) -> mesh::protocol::Response {
        match request {
            Request::Send {
                radio,
                destination,
                payload,
            } => {
                mesh::protocol::Response::ok_with_data(self.radio.send(radio, payload, destination))
            }
            Request::LinkSteer {
                node,
                radio,
                reason,
            } => mesh::protocol::Response::ok_with_data(self.radio.link_steer(node, radio, reason)),
            Request::DiscoveryActive { medium, to } => {
                if let Some(destination) = to {
                    if destination.starts_with("udp://") {
                        return match self.discovery.directed_request(&destination).await {
                            Ok(value) => {
                                maybe_sync_shared_discovery_dir(self.discovery.engine(), true);
                                mesh::protocol::Response::ok_with_data(value)
                            }
                            Err(error) => mesh::protocol::Response::err(error.to_string()),
                        };
                    }
                    // NOW has no directed discovery of its own: its discovery is the
                    // broadcast announce in each discovery window, and anything
                    // directed is QUIC (`probe`) over the NOW bearer.
                    let _ = medium;
                    return mesh::protocol::Response::err(format!(
                        "discovery.active to={destination}: only udp://HOST is supported; NOW discovery is broadcast and directed checks are QUIC probes"
                    ));
                }
                let all_available = medium.is_none();
                let wants_multicast = all_available
                    || matches!(medium.as_deref(), Some("all" | "mcast" | "udp" | "udp6"));
                let wants_esp_uart = all_available
                    || matches!(medium.as_deref(), Some("all" | "uart" | "esp" | "now" | "nan"));
                // A launcher with an empty ownership allow-list is the
                // UDP-only companion personality.  It may still solicit
                // discovery on the shared UDP socket, but it must never let
                // the radio adapter choose a fallback interface.
                let mut result = if self.wifi_owned_interfaces().names().is_empty() {
                    serde_json::json!({
                        "ok": true,
                        "submissions": {"wifi": {"ok": true, "state": "not_owned"}}
                    })
                } else {
                    self.radio.discovery_active(medium, None)
                };
                if wants_multicast {
                    result["submissions"]["udp_multicast"] =
                        match self.discovery.broadcast_request().await {
                            Ok(report) => report,
                            Err(error) => {
                                serde_json::json!({"ok": false, "error": error.to_string()})
                            }
                        };
                    result["ok"] = serde_json::json!(
                        result["ok"] == true
                            && result["submissions"]["udp_multicast"]["accepted"] == true
                    );
                }
                if wants_esp_uart {
                    result["submissions"]["esp_uart"] =
                        scan_esp_uart_observers(self.discovery.engine(), None, 1_500).await;
                }
                maybe_sync_shared_discovery_dir(self.discovery.engine(), true);
                mesh::protocol::Response::ok_with_data(result)
            }
            Request::NanWakeup { to } => {
                mesh::protocol::Response::ok_with_data(self.radio.nan_wakeup(to))
            }
            Request::MessagesHistory { keys, limit } => {
                mesh::protocol::Response::ok_with_data(self.radio.history(keys, limit))
            }
            Request::WifiInterfaceList => {
                mesh::protocol::Response::ok_with_data(self.radio.wifi_interface_list())
            }
            Request::WifiInterfaceUp { iface } => {
                match self.owned_wifi_iface(iface, lmesh_wifi::Operation::Nan) {
                    Ok(iface) => mesh::protocol::Response::ok_with_data(
                        self.radio.wifi_interface_up(Some(iface)),
                    ),
                    Err(error) => mesh::protocol::Response::err(error.to_string()),
                }
            }
            Request::WifiInterfaceChannel { iface, channel } => {
                match self.owned_wifi_iface(iface, lmesh_wifi::Operation::Nan) {
                    Ok(iface) => mesh::protocol::Response::ok_with_data(
                        self.radio.wifi_interface_set_channel(Some(iface), channel),
                    ),
                    Err(error) => mesh::protocol::Response::err(error.to_string()),
                }
            }
            Request::DiscoveryStatus => {
                mesh::protocol::Response::ok_with_data(common_discovery_status(&self.radio))
            }
            Request::NanStatus => match self.owned_wifi_iface(None, lmesh_wifi::Operation::Nan) {
                Ok(iface) => {
                    mesh::protocol::Response::ok_with_data(self.radio.nan_status(Some(iface)))
                }
                Err(error) => mesh::protocol::Response::err(error.to_string()),
            },
            Request::ObjectNanDryRun { image_size, mtu } => mesh::protocol::Response::ok_with_data(
                nan_object_dry_run(image_size, mtu.unwrap_or(1_200)),
            ),
            Request::WifiApStartOpen {
                iface,
                ssid,
                channel,
                ht40,
                beacon_interval_tu,
            } => {
                match self.owned_wifi_iface(iface, lmesh_wifi::Operation::Ap) {
                    Ok(iface) => mesh::protocol::Response::ok_with_data(
                        self.radio.wifi_ap_start_open_on_child(
                            Some(iface),
                            ssid,
                            channel,
                            ht40,
                            // lmesh owns the optional lab AP; its quiet
                            // channel anchor is 500 TU by default. The
                            // independently supervised lmesh-wifi AP keeps
                            // the normal 100-TU default in its own handler.
                            beacon_interval_tu.unwrap_or(500),
                        ),
                    ),
                    Err(error) => mesh::protocol::Response::err(error),
                }
            }
            Request::WifiApStop { iface } => {
                match self.owned_wifi_iface(iface, lmesh_wifi::Operation::Ap) {
                    Ok(iface) => {
                        mesh::protocol::Response::ok_with_data(self.radio.wifi_ap_stop(Some(iface)))
                    }
                    Err(error) => mesh::protocol::Response::err(error),
                }
            }
            Request::WifiStaJoinOpen { iface, ssid } => mesh::protocol::Response::ok_with_data(
                self.radio.wifi_sta_join_open(iface, ssid, None, None),
            ),
            Request::TransportSet {
                kind,
                iface,
                ssid,
                passphrase,
                bssid,
                channel,
                nan_dw_interval: _,
                now: _,
                ap,
                open,
            } => {
                let ap = ap == Some(1);
                let open = open.as_ref().is_some_and(TransportFlagRequest::is_enabled);
                let kind = kind.as_ref().and_then(TransportKindRequest::as_name);
                let kind_ok = match kind {
                    None | Some("sta") if !ap => true,
                    None | Some("nan") if ap => true,
                    _ => false,
                };
                if !kind_ok {
                    mesh::protocol::Response::err(
                        "Linux transport.set expects kind=sta or kind=nan with ap=1",
                    )
                } else {
                    mesh::protocol::Response::ok_with_data(
                        self.wifi_service
                            .transport_start(iface, ssid, passphrase, bssid, channel, ap, open),
                    )
                }
            }
            Request::WifiStaConfigureIpv4 {
                iface,
                address,
                prefix,
            } => mesh::protocol::Response::ok_with_data(
                self.radio.wifi_sta_configure_ipv4(iface, address, prefix),
            ),
        }
    }

    /// Host status for the shared connection-diagnostic surface. The radio
    /// compatibility block keeps its established shape; the host identity
    /// fields mirror the firmware `status` vocabulary.
    pub fn host_status(&self) -> mesh::protocol::Response {
        let mut status = self.radio.status().as_object().cloned().unwrap_or_default();
        status.insert("status".to_owned(), serde_json::json!("ok"));
        status.insert("role".to_owned(), serde_json::json!("host"));
        status.insert("service".to_owned(), serde_json::json!("lmesh"));
        status.insert(
            "version".to_owned(),
            serde_json::json!(env!("CARGO_PKG_VERSION")),
        );
        status.insert(
            "uptime_secs".to_owned(),
            serde_json::json!(service_uptime_secs()),
        );
        mesh::protocol::Response::ok_with_data(serde_json::Value::Object(status))
    }

    /// Local undirected `radio.tx`: transmit the decoded 802.11 frame on an
    /// owned interface. Directed `to` requests are forwarded before this.
    pub fn host_radio_tx_local(
        &self,
        iface: Option<String>,
        channel: u8,
        frame: &[u8],
        rate_mbps: Option<u8>,
    ) -> mesh::protocol::Response {
        mesh::protocol::Response::ok_with_data(self.radio.wifi_raw_send_frame(
            iface,
            Some(channel),
            Some("monitor".to_owned()),
            frame,
            rate_mbps,
        ))
    }

    /// Apply the shared radio-lab control fields the Linux adapter supports;
    /// firmware-only driver dimensions are reported as `not_owned`.
    pub fn host_radio_control(&self, fields: &dmesh_rawnan::raw_wifi::RawWifiControlRequest) -> mesh::protocol::Response {
        use dmesh_rawnan::raw_wifi::RawWifiRate;
        let mut applied = serde_json::Map::new();
        let mut not_owned = Vec::<String>::new();
        if let Some(channel) = fields.channel {
            let result = self.radio.wifi_interface_set_channel(None, channel);
            applied.insert("channel".to_owned(), result);
        }
        if let Some(rate) = fields.rate {
            // The wire enum is 0=Auto then 6..54 Mbps in ascending order.
            let profile = match rate {
                RawWifiRate::Auto => Some("auto".to_owned()),
                RawWifiRate::Mbps12 => Some("12".to_owned()),
                RawWifiRate::Mbps24 => Some("24".to_owned()),
                _ => None,
            };
            match profile {
                Some(profile) => {
                    let disable_11b = fields.disable_11b.unwrap_or(rate != RawWifiRate::Auto);
                    let result = self.radio.wifi_rate_profile(None, profile, disable_11b);
                    applied.insert("rate".to_owned(), result);
                }
                None => not_owned.push("rate".to_owned()),
            }
        } else if let Some(disable_11b) = fields.disable_11b {
            let result = self
                .radio
                .wifi_rate_profile(None, "auto".to_owned(), disable_11b);
            applied.insert("disable_11b".to_owned(), result);
        }
        for (name, present) in [
            ("interface", fields.interface.is_some()),
            ("sta_state", fields.sta_state.is_some()),
            ("promiscuous", fields.promiscuous.is_some()),
            ("dw_policy", fields.dw_policy.is_some()),
            ("rx_filter", fields.rx_filter.is_some()),
            ("ap_mode", fields.ap_mode.is_some()),
            ("mac_ack", fields.mac_ack.is_some()),
        ] {
            if present {
                not_owned.push(name.to_owned());
            }
        }
        mesh::protocol::Response::ok_with_data(serde_json::json!({
            "ok": true,
            "applied": applied,
            "not_owned": not_owned,
        }))
    }

    /// Host radio-lab snapshot in the shared counter vocabulary.
    pub fn host_radio_snapshot(&self) -> mesh::protocol::Response {
        mesh::protocol::Response::ok_with_data(self.radio.radio_snapshot())
    }

    /// Reset the host capture ledger for the shared radio-lab surface.
    pub fn host_radio_reset_counters(&self) -> mesh::protocol::Response {
        mesh::protocol::Response::ok_with_data(self.radio.reset_capture_counters())
    }

    /// Directed NAN pairing wake to one observed peer MAC.
    pub fn host_pair_wakeup(&self, to: &str) -> mesh::protocol::Response {
        match self.radio.nan_pair_wakeup(to.to_owned()) {
            Ok(value) => mesh::protocol::Response::ok_with_data(value),
            Err(error) => mesh::protocol::Response::err(error.to_string()),
        }
    }
}

/// Encode bytes as base64url (RFC 4648)
pub(crate) fn base64_url_encode(data: &[u8]) -> String {
    // Simple base64url encoding
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut result = Vec::new();

    for chunk in data.chunks(3) {
        let mut buf = [0u8; 3];
        for (i, &b) in chunk.iter().enumerate() {
            buf[i] = b;
        }

        let b1 = buf[0] >> 2;
        let b2 = ((buf[0] & 0x03) << 4) | (buf[1] >> 4);
        let b3 = ((buf[1] & 0x0f) << 2) | (buf[2] >> 6);
        let b4 = buf[2] & 0x3f;

        result.push(alphabet[b1 as usize]);
        result.push(alphabet[b2 as usize]);

        if chunk.len() > 1 {
            result.push(alphabet[b3 as usize]);
        }
        if chunk.len() > 2 {
            result.push(alphabet[b4 as usize]);
        }
    }

    String::from_utf8(result).unwrap()
}

fn resolve_lmesh_uart_socket(explicit: Option<&std::path::Path>) -> std::path::PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }
    for key in ["LMESH_UART_SOCKET", "MESH_UART_SOCKET"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return std::path::PathBuf::from(trimmed);
            }
        }
    }
    mesh::paths::resolve_service_socket("mesh-uart")
}

async fn call_mesh_uart_record(
    uart_sock: &std::path::Path,
    record: &mesh::tagged::TaggedRecord,
) -> anyhow::Result<Option<mesh::tagged::TaggedRecord>> {
    if mesh::paths::seqpacket_is_connectable(uart_sock) {
        mesh::rpc::call_seqpacket_record(uart_sock, record).await
    } else {
        let stream = tokio::net::UnixStream::connect(uart_sock).await?;
        mesh::rpc::call_stream(
            stream,
            record,
            None,
            &mesh::rpc::RpcEncoding::TaggedCbor,
        )
        .await
    }
}

fn decode_uart_hex_bytes(val: &serde_json::Value) -> Option<Vec<u8>> {
    let text = val.as_str()?;
    let hex = text.strip_prefix("hex:").unwrap_or(text).trim();
    if hex.is_empty() || !hex.len().is_multiple_of(2) || !hex.is_ascii() {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect()
}

/// Optional attached-ESP32 NOW/NAN discovery collector via `mesh-uart`.
///
/// Feeds both the attached ESP's own signed `disc.announce` (47.1) and any
/// NOW/NAN neighbor observations returned by `discovery.nodes` (6.9) directly
/// into `engine` so `lmesh`'s `discovery.nodes` stream exposes them uniformly.
pub(crate) async fn scan_esp_uart_observers(
    engine: &Arc<dmesh_discovery::Engine>,
    explicit_socket: Option<&std::path::Path>,
    duration_ms: u32,
) -> serde_json::Value {
    use dmesh_discovery::discovery::DiscoveryPacketKind;
    use dmesh_discovery::{Carrier, Received};
    use mesh::tagged::{NameOrTag, TaggedRecord};

    let uart_sock = resolve_lmesh_uart_socket(explicit_socket);
    if !uart_sock.exists() {
        return serde_json::json!({
            "ok": true,
            "state": "unavailable",
            "observations": 0,
        });
    }

    let mut ports: Vec<String> = std::env::var("LMESH_ESP_UART_PORTS")
        .ok()
        .map(|v| {
            v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let status_req = TaggedRecord {
        component: NameOrTag::Name("uart".into()),
        method: NameOrTag::Name("status".into()),
        id: Some(serde_json::json!(1)),
        ..Default::default()
    };
    if let Ok(Ok(Some(reply))) = tokio::time::timeout(
        Duration::from_secs(2),
        call_mesh_uart_record(&uart_sock, &status_req),
    )
    .await
        && let Some(open) = reply
            .result
            .as_ref()
            .and_then(|r| r.get("open"))
            .and_then(serde_json::Value::as_array)
    {
        for item in open {
            if let Some(port) = item.get("port").and_then(serde_json::Value::as_str)
                && !port.is_empty()
                && !ports.iter().any(|p| p == port)
            {
                ports.push(port.to_owned());
            }
        }
    }

    if ports.is_empty() {
        return serde_json::json!({
            "ok": true,
            "state": "no_open_ports",
            "observations": 0,
        });
    }

    let mut total_observed = 0usize;
    let mut errors = Vec::new();
    for port in &ports {
        let uart_to = if port.starts_with("uart://") {
            port.clone()
        } else {
            format!("uart://{port}")
        };
        // 1. Fetch attached ESP's own signed `disc.announce` (47.1).
        let ann_req = TaggedRecord {
            component: NameOrTag::Tag(47),
            method: NameOrTag::Tag(1),
            id: Some(serde_json::json!(1)),
            to: Some(serde_json::json!(uart_to.clone())),
            timeout: Some(2_000),
            ..Default::default()
        };
        if let Ok(Ok(Some(reply))) = tokio::time::timeout(
            Duration::from_secs(3),
            call_mesh_uart_record(&uart_sock, &ann_req),
        )
        .await
            && let Some(raw) = reply
                .result
                .as_ref()
                .and_then(|r| r.get("record").or_else(|| r.get("1")))
                .and_then(decode_uart_hex_bytes)
        {
            let carrier = Carrier::radio("uart", &uart_to, DiscoveryPacketKind::Other);
            if matches!(engine.on_datagram(&carrier, &raw), Received::Announce { .. }) {
                total_observed += 1;
            }
        }

        // 2. Collect NOW/NAN neighbor observations via `mesh-uart`'s `discovery.nodes` (6.9).
        let nodes_req = TaggedRecord {
            component: NameOrTag::Tag(6),
            method: NameOrTag::Tag(9),
            id: Some(serde_json::json!(2)),
            to: Some(serde_json::json!(uart_to.clone())),
            timeout: Some(u64::from(duration_ms).saturating_add(2_000)),
            env: [
                (NameOrTag::Tag(1), serde_json::json!(duration_ms)),
                (NameOrTag::Tag(3), serde_json::json!(true)),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        match tokio::time::timeout(
            Duration::from_millis(u64::from(duration_ms).saturating_add(3_000)),
            call_mesh_uart_record(&uart_sock, &nodes_req),
        )
        .await
        {
            Ok(Ok(Some(reply))) => {
                if let Some(rows) = reply
                    .result
                    .as_ref()
                    .and_then(|r| r.get("observations"))
                    .and_then(serde_json::Value::as_array)
                {
                    for row in rows {
                        let Some(raw) = row.get("record").and_then(decode_uart_hex_bytes) else {
                            continue;
                        };
                        let bearer = row
                            .get("bearer")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("now");
                        let peer = row
                            .get("peer")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or(uart_to.as_str());
                        let rssi_dbm = row
                            .get("rssi_dbm")
                            .and_then(serde_json::Value::as_i64)
                            .and_then(|v| i16::try_from(v).ok());
                        let channel = row
                            .get("channel")
                            .and_then(serde_json::Value::as_u64)
                            .and_then(|v| u8::try_from(v).ok());
                        let mut carrier =
                            Carrier::radio(bearer, peer, DiscoveryPacketKind::ActivePublish);
                        carrier.rssi_dbm = rssi_dbm;
                        carrier.channel = channel;
                        if matches!(engine.on_datagram(&carrier, &raw), Received::Announce { .. }) {
                            total_observed += 1;
                        }
                    }
                }
            }
            Ok(Ok(None)) => errors.push(format!("{uart_to}: empty discovery.nodes response")),
            Ok(Err(err)) => errors.push(format!("{uart_to}: {err}")),
            Err(_) => errors.push(format!("{uart_to}: timed out")),
        }
    }

    serde_json::json!({
        "ok": errors.is_empty(),
        "state": "ok",
        "ports": ports,
        "observations": total_observed,
        "errors": errors,
    })
}

static LAST_DISCOVERY_DIR_SYNC_MS: AtomicU64 = AtomicU64::new(0);
const DISCOVERY_DIR_SYNC_THROTTLE_MS: u64 = 1_000;

fn resolve_shared_discovery_dir() -> Option<std::path::PathBuf> {
    for key in [
        "LMESH_DISCOVERY_DIR",
        "DMESH_DISCOVERY_DIR",
        "SSH_MESH_DISCOVERY_DIR",
    ] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(std::path::PathBuf::from(trimmed));
            }
        }
    }
    None
}

fn maybe_sync_shared_discovery_dir(engine: &dmesh_discovery::Engine, force: bool) {
    let Some(dir) = resolve_shared_discovery_dir() else {
        return;
    };
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    if !force {
        let prev = LAST_DISCOVERY_DIR_SYNC_MS.load(Ordering::Relaxed);
        if now_ms.saturating_sub(prev) < DISCOVERY_DIR_SYNC_THROTTLE_MS {
            return;
        }
    }
    LAST_DISCOVERY_DIR_SYNC_MS.store(now_ms, Ordering::Relaxed);
    if let Err(err) = sync_engine_to_discovery_dir(engine, &dir, "lmesh") {
        tracing::debug!(dir = %dir.display(), error = %err, "shared discovery dir sync failed");
    }
}

/// Mirror `engine`'s current observed devices into `<root_dir>/<writer>/<device_id>.json`
/// using atomic temp-file renames, and prune stale files previously written by `<writer>`.
///
/// Because `lmesh` writes into its own `<writer>` subdirectory inside `ssh-mesh`'s discovery
/// database directory (same UID), both daemons can share one on-disk discovery database
/// without lock contention or clobbering observations from other sources.
pub fn sync_engine_to_discovery_dir(
    engine: &dmesh_discovery::Engine,
    root_dir: &Path,
    writer: &str,
) -> Result<usize> {
    let writer_dir = root_dir.join(writer);
    std::fs::create_dir_all(&writer_dir)?;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));

    let mut written_files = std::collections::HashSet::new();
    let mut written = 0usize;
    for device in engine.devices() {
        let Some(raw_record) = device.record.as_deref().filter(|r| !r.is_empty()) else {
            continue;
        };
        let announce = device.announce.as_ref();
        let vip6 = device.vip6();
        let canonical_id = vip6
            .map(|ip| hex_encode(&ip.octets()[8..]))
            .unwrap_or_else(|| device.id.clone());
        let public_key = announce
            .filter(|a| !a.public_key().is_empty())
            .map(|a| hex_encode(a.public_key()));
        let name = announce
            .and_then(|a| a.device_name())
            .map(str::to_owned);
        let domain = announce
            .and_then(|a| a.device_domain())
            .map(str::to_owned);
        let udp_ep = device.udp_endpoint().ok().map(|sa| format!("quic://{sa}"));

        let mut paths = Vec::new();
        for (bearer, obs) in &device.observations {
            let peer_mac = parse_unicast_mac(&obs.last_peer).map(|_| obs.last_peer.clone());
            let endpoint = if bearer == "udp_multicast" || bearer == "udp" {
                udp_ep.clone()
            } else if bearer == "now" || bearer == "nan" {
                peer_mac.as_ref().map(|m| format!("espnow://{m}"))
            } else if bearer == "uart" && obs.last_peer.starts_with("uart://") {
                Some(obs.last_peer.clone())
            } else {
                None
            };
            paths.push(serde_json::json!({
                "source": writer,
                "reporter": writer,
                "bearer": bearer,
                "peer_mac": peer_mac,
                "endpoint": endpoint,
                "rssi_dbm": obs.last_rssi_dbm,
                "channel": obs.last_channel,
                "last_seen_ms": u64::try_from(obs.last_seen_ms.max(0)).unwrap_or(now_ms),
                "origin_crawled": device.crawled_via.contains_key(bearer),
                "retained": true,
                "via_observer": device.crawled_via.get(bearer).map(|v| hex_encode(v)),
            }));
        }
        let primary_endpoint = paths
            .iter()
            .find_map(|p| p.get("endpoint").and_then(serde_json::Value::as_str).map(str::to_owned))
            .or(udp_ep);
        let last_seen_ms = u64::try_from(device.last_seen_ms.max(0)).unwrap_or(now_ms);

        let payload = serde_json::json!({
            "device_id": canonical_id,
            "observed_at": last_seen_ms / 1000,
            "last_seen_ms": last_seen_ms,
            "updated_ms": now_ms,
            "endpoint": primary_endpoint,
            "raw_announce": hex_encode(raw_record),
            "identity": {
                "name": name,
                "domain": domain,
                "public_key": public_key,
                "vip6": vip6.map(|ip| ip.to_string()),
            },
            "paths": paths,
        });

        let file_name = format!("{canonical_id}.json");
        let tmp_path = writer_dir.join(format!(".{canonical_id}.json.tmp"));
        let final_path = writer_dir.join(&file_name);
        std::fs::write(&tmp_path, serde_json::to_vec_pretty(&payload)?)?;
        std::fs::rename(&tmp_path, &final_path)?;
        written_files.insert(file_name);
        written += 1;
    }

    // Prune files for devices that expired or were cleared from `lmesh`'s engine.
    if let Ok(entries) = std::fs::read_dir(&writer_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.ends_with(".json") && !name.starts_with('.') && !written_files.contains(name) {
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    Ok(written)
}

#[cfg(test)]
mod tests {
    #[test]
    fn nan_object_dry_run_rejects_a_data_bearer() {
        let result = super::nan_object_dry_run(10_000, 1_200);
        assert_eq!(result["ok"], false);
        assert_eq!(result["bearer"], "nan-discovery");
    }

    use super::*;

    #[test]
    fn wifi_link_rows_are_typed_and_carry_a_byte_string_peer() {
        use crate::rpc_router::{TaggedCbor, WifiLink};
        let mut link = dmesh_rawnan::raw_wifi::WifiLinkMetrics::new();
        link.peer_mac = Some([0x02, 0, 0, 0, 0, 0x2a]);
        link.rx_bytes = Some(1_000);
        link.signal_dbm = Some(-50);
        let response = TelemetryWifiLinkResponse {
            links: Some(vec![WifiLink::from(&link)]),
            ..Default::default()
        };
        // Through the generated marshalling, on the wire.
        let wire = response.encode_cbor();
        // Part 1: key 3 (peer_mac) followed by a 6-byte string (0x86).
        assert!(wire.windows(8).any(|w| w == [0x03, 0x86, 0x02, 0, 0, 0, 0, 0x2a]));
        let back = TelemetryWifiLinkResponse::decode_cbor(&wire).unwrap();
        let row = &back.links.unwrap()[0];
        assert_eq!(row.rx_bytes, Some(1_000));
        assert_eq!(row.signal_dbm, Some(-50));
        assert_eq!(row.peer_mac.as_deref(), Some(&[0x02, 0, 0, 0, 0, 0x2a][..]));
    }

    #[test]
    fn compact_dmesh_stream_response_normalizes_for_mesh_http_and_ssh() {
        let mut response = [0u8; 64];
        let used = frpc::envelope::encode_numeric_response(
            crate::rpc_router::TELEMETRY_COMPONENT,
            crate::rpc_router::NOW_METRICS_METHOD,
            42,
            &[fval::wire::op::TRUE],
            &mut response,
        )
        .unwrap();

        let record = decode_stream_response(&response[..used]).unwrap();
        assert_eq!(record.id, Some(serde_json::json!(42)));
        assert_eq!(record.result, Some(serde_json::json!(true)));
        assert!(record.error.is_none());
        assert_eq!(record.kind().unwrap(), mesh::tagged::RecordKind::Response);
    }

    #[test]
    fn test_base64_url_encode() {
        let data = b"hello world";
        let encoded = base64_url_encode(data);
        assert!(!encoded.contains('+'));
        assert!(!encoded.contains('/'));
        assert!(!encoded.contains('='));
    }

    #[test]
    fn retired_wifi_methods_are_not_flat_json_requests() {
        for method in [
            "wifi.ap.status",
            "wifi.ap.stations",
            "wifi.sta.status",
            "wifi.interface.status",
            "wifi.raw.listen",
            "wifi.raw.stop",
            "wifi.raw.send",
            "wifi.raw.ping",
            "wifi.raw.check",
            "wifi.raw.metrics",
            "wifi.nan.status",
            "wifi.nan.listen",
            "wifi.nan.ping",
            "wifi.nan.active_publish",
            "wifi.rawnan.status",
            "wifi.rawnan.listen",
            "wifi.rawnan.ping",
            "wifi.rawnan.active_publish",
        ] {
            assert!(
                serde_json::from_value::<Request>(serde_json::json!({"method": method})).is_err(),
                "{method}"
            );
        }
    }

    #[test]
    fn now_route_accepts_shared_espnow_uri_and_legacy_mac() {
        let peer = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        assert_eq!(
            parse_now_destination("espnow://02:11:22:33:44:55"),
            Some(peer)
        );
        assert_eq!(parse_now_destination("02:11:22:33:44:55"), Some(peer));
        assert_eq!(parse_now_destination("espnow://ff:ff:ff:ff:ff:ff"), None);
        assert_eq!(
            mesh_discovery_key("mesh://fc00::a4"),
            Some("fc00::a4".into())
        );
        assert_eq!(mesh_discovery_key("espnow://02:11:22:33:44:55"), None);
    }

    #[test]
    fn active_discovery_distinguishes_broadcast_from_an_explicit_path() {
        let broadcast = serde_json::from_value::<Request>(serde_json::json!({
            "method": "discovery.active"
        }))
        .unwrap();
        assert!(matches!(
            broadcast,
            Request::DiscoveryActive {
                medium: None,
                to: None
            }
        ));

        let directed = serde_json::from_value::<Request>(serde_json::json!({
            "method": "discovery.active",
            "medium": "udp6",
            "to": "udp://[fe80::7%3]:3339"
        }))
        .unwrap();
        assert!(matches!(
            directed,
            Request::DiscoveryActive {
                medium: Some(medium),
                to: Some(to)
            } if medium == "udp6" && to == "udp://[fe80::7%3]:3339"
        ));
        assert!(
            serde_json::from_value::<Request>(serde_json::json!({
                "method": "discovery.broadcast"
            }))
            .is_err()
        );
    }

    #[test]
    fn nan_wakeup_is_a_local_observer_action_with_a_mac_target() {
        let request = serde_json::from_value::<Request>(serde_json::json!({
            "method": "nan.wakeup",
            "to": "d8:a0:1d:4c:5e:1c"
        }))
        .unwrap();
        assert!(matches!(request, Request::NanWakeup { to }
            if to == "d8:a0:1d:4c:5e:1c"));
    }


    #[test]
    fn explicit_udp_target_accepts_numeric_link_local_scope() {
        assert_eq!(
            explicit_udp_endpoint("udp://[fe80::44%7]:3339")
                .unwrap()
                .unwrap(),
            SocketAddr::V6(std::net::SocketAddrV6::new(
                "fe80::44".parse().unwrap(),
                3339,
                0,
                7,
            ))
        );
        assert_eq!(
            explicit_udp_endpoint("udp://[fe80::44%7]")
                .unwrap()
                .unwrap(),
            SocketAddr::V6(std::net::SocketAddrV6::new(
                "fe80::44".parse().unwrap(),
                STABLE_WIFI_UDP_PORT,
                0,
                7,
            ))
        );
        assert_eq!(
            LocalDiscovery::explicit_discovery_udp_endpoint("udp://[fe80::44%7]")
                .unwrap()
                .unwrap(),
            SocketAddr::V6(std::net::SocketAddrV6::new(
                "fe80::44".parse().unwrap(),
                DISCOVERY_MULTICAST_PORT,
                0,
                7,
            ))
        );
        assert_eq!(
            LocalDiscovery::explicit_discovery_udp_endpoint("udp://[fe80::44%7]:3339")
                .unwrap()
                .unwrap(),
            SocketAddr::V6(std::net::SocketAddrV6::new(
                "fe80::44".parse().unwrap(),
                DISCOVERY_MULTICAST_PORT,
                0,
                7,
            ))
        );
    }

    #[test]
    fn stale_receiver_local_ipv6_scope_is_not_a_route() {
        let live = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::44".parse().unwrap(),
            3339,
            0,
            5,
        ));
        let stale = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::44".parse().unwrap(),
            3339,
            0,
            588_879,
        ));
        assert!(udp6_peer_has_scope_in(&live, [5]));
        assert!(!udp6_peer_has_scope_in(&stale, [5]));
        assert!(!udp6_peer_has_scope_in(&live, []));
    }

    #[test]
    fn semantic_inventory_routes_name_to_advertised_ipv6_on_observed_scope() {
        let inventory = serde_json::json!({
            "devices": [{
                "identity": "e7",
                "announce": {
                    "udp_link_local_v6": "fe80::16c1:9fff:fee4:5d48",
                    "udp_port": 3339,
                },
                "observations": {
                    "udp_multicast": {
                        "last_peer": "[fe80::16c1:9fff:fee4:5d48%5]:3339",
                    },
                },
            }],
        });
        assert_eq!(
            semantic_inventory_udp_peer(&inventory, "e7"),
            Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                "fe80::16c1:9fff:fee4:5d48".parse().unwrap(),
                3339,
                0,
                5,
            )))
        );
        assert_eq!(semantic_inventory_udp_peer(&inventory, "unknown"), None);
    }


    #[test]
    fn semantic_inventory_uses_observed_ipv6_path_when_legacy_announce_omits_it() {
        let inventory = serde_json::json!({
            "devices": [{
                "identity": "e9",
                "announce": {},
                "observations": {
                    "udp_multicast": {
                        "last_peer": "[fe80::226e:f1ff:fe13:b170%5]:3337",
                    },
                },
            }],
        });

        assert_eq!(
            semantic_inventory_udp_peer(&inventory, "e9"),
            Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                "fe80::226e:f1ff:fe13:b170".parse().unwrap(),
                3337,
                0,
                5,
            )))
        );
    }

    #[test]
    fn semantic_inventory_never_uses_multicast_port_as_a_quic_path() {
        let inventory = serde_json::json!({
            "devices": [{
                "identity": "legacy-discovery-only",
                "announce": {},
                "observations": {
                    "udp_multicast": {
                        "last_peer": "[fe80::44%5]:5227",
                    },
                },
            }],
        });

        assert_eq!(
            semantic_inventory_udp_peer(&inventory, "legacy-discovery-only"),
            None,
            "UDP multicast ingress is discovery-only, not a QUIC route"
        );
    }

    #[test]
    fn semantic_inventory_uses_announced_port_with_multicast_scope() {
        let inventory = serde_json::json!({
            "devices": [{
                "identity": "legacy-with-normal-port",
                "announce": {
                    "udp_port": 3339,
                },
                "observations": {
                    "udp_multicast": {
                        "last_peer": "[fe80::44%5]:5227",
                    },
                },
            }],
        });

        assert_eq!(
            semantic_inventory_udp_peer(&inventory, "legacy-with-normal-port"),
            Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                "fe80::44".parse().unwrap(),
                3339,
                0,
                5,
            )))
        );
    }

    #[test]
    fn semantic_inventory_rejects_link_local_endpoint_from_another_ingress_link() {
        let inventory = serde_json::json!({
            "devices": [{
                "identity": "cross-link-host",
                "announce": {
                    "udp_link_local_v6": "fe80::2c41:eeff:fe44:bd03",
                    "udp_port": 3336,
                },
                "observations": {
                    "udp_multicast": {
                        "last_peer": "[fe80::7619:f8ff:fe17:de65%5]:3336",
                    },
                },
            }],
        });

        assert_eq!(
            semantic_inventory_udp_peer(&inventory, "cross-link-host"),
            None,
            "an ingress scope cannot route another link's link-local endpoint"
        );
    }

    #[test]
    fn semantic_inventory_skips_nan_only_duplicate_before_scoped_udp_route() {
        let inventory = serde_json::json!({
            "devices": [
                {
                    "identity": "phone",
                    "announce": {
                        "udp_link_local_v6": "fe80::9b8e:1f1d:6a40:2304",
                        "udp_port": 3336,
                    },
                    "observations": {
                        "nan": { "last_peer": "5e:ec:ed:ae:cb:56" },
                    },
                },
                {
                    "identity": "phone",
                    "announce": {
                        "udp_link_local_v6": "fe80::9b8e:1f1d:6a40:2304",
                        "udp_port": 3336,
                    },
                    "observations": {
                        "udp_multicast": {
                            "last_peer": "[fe80::9b8e:1f1d:6a40:2304%5]:3336",
                        },
                    },
                },
            ],
        });

        assert_eq!(
            semantic_inventory_udp_peer(&inventory, "phone"),
            Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                "fe80::9b8e:1f1d:6a40:2304".parse().unwrap(),
                3336,
                0,
                5,
            )))
        );
    }

    #[tokio::test]
    async fn test_local_discovery_creation() {
        let discovery = LocalDiscovery::new(None).await.unwrap();
        assert!(!discovery.public_key_b64().is_empty());
    }

    #[tokio::test]
    async fn nan_publish_service_info_is_a_common_bounded_announce() {
        let discovery = LocalDiscovery::new(None).await.unwrap();
        let wire = discovery.nan_announce_service_info(17).unwrap();
        assert!(wire.len() <= dmesh_rawnan::NAN_ACTIVE_PUBLISH_MAX_LEN);
        let announce = dmesh_discovery::announce::decode_announce(&wire).unwrap();
        assert_eq!(announce.kind, dmesh_discovery::announce::ANNOUNCE_DISCOVERY);
        assert_eq!(announce.uptime_secs, 17);
        assert_eq!(
            announce.device_id(),
            dmesh_discovery::announce::identity_hint(discovery.public_key_bytes()).unwrap()
        );
        assert_eq!(
            &dmesh_discovery::announce::virtual_ip6(discovery.public_key_bytes()).unwrap()[8..],
            announce.device_id()
        );
        assert!(announce.has_identity());
        assert_eq!(announce.public_key(), discovery.public_key_bytes());
    }

    #[tokio::test]
    async fn the_signed_announce_is_a_verifiable_host_record_with_the_configured_endpoint() {
        let mut discovery = LocalDiscovery::new(None).await.unwrap();
        discovery.configure_announce_udp6("nonexistent-lan", 3337);
        let announce = discovery.signed_discovery_announce(0).unwrap();
        assert!(announce.has_identity());
        let mut wire = [0u8; 512];
        let used = dmesh_discovery::announce::encode(announce, &mut wire).unwrap();
        assert!(dmesh_discovery::announce::verify_identity(&wire[..used]));
        assert_eq!(announce.device_class, dmesh_discovery::announce::DEVICE_CLASS_HOST);
        assert!(announce.probe_capabilities & dmesh_discovery::announce::PROBE_CAP_NOW != 0);
        // No interface belongs to that label, so no endpoint is advertised
        // rather than a guessed one.
        assert_eq!(announce.udp_link_local_v6(), None);
        // The engine never lists itself.
        assert!(discovery.engine().devices().is_empty());
    }

    #[tokio::test]
    async fn test_local_discovery_full_lifecycle() {
        // Create a discovery instance
        let mut discovery = LocalDiscovery::new(None).await.unwrap();
        let key = discovery.public_key_b64().to_string();

        tracing::info!("Discovery key: {}", key);

        // Start the discovery service
        // Note: This may fail in test environments due to permission issues
        // or if another test is already using the multicast port
        if let Err(e) = discovery.start().await {
            tracing::warn!("Could not start discovery in test: {}", e);
            // This is acceptable in test environments where multicast may not be available
            return;
        }

        // Wait a moment for sockets to be ready
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // Send an announcement
        if let Err(e) = discovery.announce().await {
            tracing::warn!("Could not send announcement in test: {}", e);
            return;
        }

        // Wait for the announcement to be processed
        tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;

        // Check if we received our own announcement (multicast loopback)
        let nodes = discovery.engine().devices();
        tracing::info!("Discovery received {} nodes", nodes.len());

        // In some systems, multicast loopback is enabled and we'll receive our own announcement
        // In others, it may not work in test environments
        // So we don't assert a specific count, just that the test completes successfully
    }

    #[test]
    fn parse_mux_destination_accepts_tcp_with_default_port_and_uds_paths() {
        assert_eq!(
            parse_mux_destination("mux://127.0.0.1").unwrap(),
            Some(MuxEndpoint::Tcp("127.0.0.1:5229".parse().unwrap()))
        );
        assert_eq!(
            parse_mux_destination("tcp://127.0.0.1:15229").unwrap(),
            Some(MuxEndpoint::Tcp("127.0.0.1:15229".parse().unwrap()))
        );
        assert_eq!(
            parse_mux_destination("mux:///run/mesh/lmesh/mesh.mux.sock").unwrap(),
            Some(MuxEndpoint::Uds(std::path::PathBuf::from(
                "/run/mesh/lmesh/mesh.mux.sock"
            )))
        );
        assert_eq!(
            parse_mux_destination("unix:///tmp/test.mux.sock").unwrap(),
            Some(MuxEndpoint::Uds(std::path::PathBuf::from(
                "/tmp/test.mux.sock"
            )))
        );
        assert_eq!(parse_mux_destination("udp://127.0.0.1:3339").unwrap(), None);
        assert_eq!(parse_mux_destination("espnow://02:11:22:33:44:55").unwrap(), None);
    }

    #[tokio::test]
    async fn tokio_mux_client_to_server_request_and_probe_mux_against_serve_mux_connection() {
        use crate::rpc_router::{
            Call, DIAGNOSTIC_COMPONENT, DIAGNOSTIC_STATUS_METHOD, Handler, Method,
            ProbeStreamHandler, Registry, RegistryStreamHandler, Reply, methods,
        };
        use quic_tools::{
            ProbeDirection, ProbeServiceRequest, encode_probe_handler_request, probe_mux,
        };

        #[derive(Clone, Copy)]
        struct EchoStatusHandler;
        impl Handler for EchoStatusHandler {
            fn call<'a>(&'a self, call: Call<'a>) -> Reply<'a> {
                Box::pin(async move {
                    let id = call.record.id?;
                    let mut out = [0u8; 64];
                    let used = frpc::envelope::encode_numeric_response(
                        DIAGNOSTIC_COMPONENT,
                        DIAGNOSTIC_STATUS_METHOD,
                        id,
                        &[fval::wire::op::TRUE],
                        &mut out,
                    )?;
                    Some(out[..used].to_vec())
                })
            }
        }

        let registry = Arc::new(Registry::new());
        assert!(registry.register(
            Method::new(
                DIAGNOSTIC_COMPONENT,
                "diagnostic",
                DIAGNOSTIC_STATUS_METHOD,
                "status",
            ),
            EchoStatusHandler,
        ));
        assert!(registry.register_stream(
            methods::PROBE_HANDLER,
            ProbeStreamHandler,
        ));
        let handler = Arc::new(RegistryStreamHandler::new(
            registry,
        ));

        // 1. Direct duplex stream with `serve_mux_connection`, `request_mux_stream_on`, and `probe_mux`.
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(serve_mux_connection(
            server_io,
            handler.clone(),
            quic_mux::TokioMuxConfig::default(),
        ));
        let (client_mux, _acceptor) =
            quic_mux::TokioMux::client(client_io, quic_mux::TokioMuxConfig::default());

        let mut req_buf = [0u8; 64];
        let req_len = frpc::envelope::encode_numeric_empty_request(
            DIAGNOSTIC_COMPONENT,
            DIAGNOSTIC_STATUS_METHOD,
            77,
            &mut req_buf,
        )
        .unwrap();
        let raw_reply =
            request_mux_stream_on(&client_mux, &req_buf[..req_len], Duration::from_secs(5))
                .await
                .unwrap();
        let decoded = decode_stream_response(&raw_reply).unwrap();
        assert_eq!(decoded.id, Some(serde_json::json!(77)));
        assert_eq!(decoded.result, Some(serde_json::json!(true)));

        for direction in [
            ProbeDirection::Download,
            ProbeDirection::Upload,
            ProbeDirection::Both,
        ] {
            let mut probe_req = ProbeServiceRequest::new(16_384, 1024);
            probe_req.direction = direction;
            probe_req.verify = true;
            let mut hdr = [0u8; 160];
            let hdr_len = encode_probe_handler_request(probe_req, 88, &mut hdr).unwrap();
            let result = probe_mux(&client_mux, &hdr[..hdr_len], probe_req)
                .await
                .unwrap();
            let expected_bytes = if direction == ProbeDirection::Both {
                32_768
            } else {
                16_384
            };
            assert_eq!(result.bytes, expected_bytes);
            assert_eq!(result.callback_errors, [0; 6]);
        }

        client_mux.close();
        server_task.await.unwrap();

        // 2. `LmeshService::forward_tagged_record_with_timeout` and `probe_exchange` over `mux://` TCP listener.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tcp_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let _ = stream.set_nodelay(true);
                let h = handler.clone();
                tokio::spawn(async move {
                    crate::mesh_runtime::serve_mux_stream_connection(
                        stream,
                        h,
                        quic_mux::TokioMuxConfig::default(),
                    )
                    .await;
                });
            }
        });

        let discovery = Arc::new(LocalDiscovery::new(None).await.unwrap());
        let service = LmeshService::new(discovery);
        let destination = format!("mux://{addr}");

        let forwarded = service
            .forward_tagged_record_with_timeout(
                &destination,
                &req_buf[..req_len],
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(forwarded.id, Some(serde_json::json!(77)));
        assert_eq!(forwarded.result, Some(serde_json::json!(true)));

        let mut probe_req = ProbeServiceRequest::new(12_288, 1024);
        probe_req.direction = ProbeDirection::Both;
        probe_req.verify = true;
        let probe_res = service
            .probe_exchange(&destination, probe_req, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(probe_res.bytes, 24_576);
        assert_eq!(probe_res.callback_errors, [0; 6]);

        tcp_task.abort();
    }

    #[tokio::test]
    async fn lmesh_esp_uart_observer_feeds_attached_esp_and_now_neighbors_into_discovery_engine() {
        use dmesh_discovery::{Engine, NoFacts, P256Identity, UnsignedIdentity};
        use mesh::tagged::NameOrTag;
        use mesh::wire::{read_cbor_record, response_ok, write_cbor_record};

        let dir = tempfile::tempdir().unwrap();
        let engine = Arc::new(Engine::new(
            Arc::new(UnsignedIdentity::from_seed(b"lmesh-host")),
            Arc::new(NoFacts),
        ));

        let missing = scan_esp_uart_observers(&engine, Some(&dir.path().join("missing.sock")), 100)
            .await;
        assert_eq!(missing["ok"], serde_json::json!(true));
        assert_eq!(missing["state"], serde_json::json!("unavailable"));

        let esp_engine = Engine::new(Arc::new(P256Identity::generate()), Arc::new(NoFacts));
        let leaf_engine = Engine::new(Arc::new(P256Identity::generate()), Arc::new(NoFacts));
        let esp_hex: String = esp_engine
            .announce_wire()
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let leaf_hex: String = leaf_engine
            .announce_wire()
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let uart_sock = dir.path().join("mesh-uart.sock");
        let listener = tokio::net::UnixListener::bind(&uart_sock).unwrap();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let esp_hex = esp_hex.clone();
                let leaf_hex = leaf_hex.clone();
                tokio::spawn(async move {
                    let Ok(Some(req)) = read_cbor_record(&mut stream).await else {
                        return;
                    };
                    let id = req.id.unwrap_or_else(|| serde_json::json!(1));
                    let reply = match (&req.component, &req.method) {
                        (NameOrTag::Name(c), NameOrTag::Name(m))
                            if c == "uart" && m == "status" =>
                        {
                            response_ok(
                                id,
                                serde_json::json!({"open": [{"port": "/dev/ttyACM9", "baud": 921600}]}),
                            )
                        }
                        (NameOrTag::Tag(47), NameOrTag::Tag(1)) => {
                            assert_eq!(req.to, Some(serde_json::json!("uart:///dev/ttyACM9")));
                            response_ok(id, serde_json::json!({"1": format!("hex:{esp_hex}")}))
                        }
                        (NameOrTag::Tag(6), NameOrTag::Tag(9)) => {
                            assert_eq!(req.to, Some(serde_json::json!("uart:///dev/ttyACM9")));
                            response_ok(
                                id,
                                serde_json::json!({
                                    "observations": [{
                                        "record": format!("hex:{leaf_hex}"),
                                        "peer": "aa:bb:cc:dd:ee:09",
                                        "rssi_dbm": -39,
                                        "bearer": "now",
                                    }]
                                }),
                            )
                        }
                        _ => mesh::wire::response_error(
                            id,
                            serde_json::json!({"error": "unexpected"}),
                        ),
                    };
                    let _ = write_cbor_record(&mut stream, &reply).await;
                });
            }
        });

        let report = scan_esp_uart_observers(&engine, Some(&uart_sock), 200).await;
        assert_eq!(report["ok"], serde_json::json!(true));
        assert_eq!(report["observations"], serde_json::json!(2));

        let devices = engine.devices();
        assert_eq!(devices.len(), 2);
        assert!(devices.iter().any(|d| d.observations.contains_key("uart")));
        assert!(devices.iter().any(|d| d.observations.contains_key("now")));

        server_task.abort();
    }

    #[test]
    fn lmesh_sync_engine_to_discovery_dir_writes_verified_json_and_prunes() {
        use dmesh_discovery::discovery::DiscoveryPacketKind;
        use dmesh_discovery::{Carrier, Engine, NoFacts, P256Identity};

        let dir = tempfile::tempdir().unwrap();
        let host_engine = Engine::new(Arc::new(P256Identity::generate()), Arc::new(NoFacts));
        let peer_engine = Engine::new(Arc::new(P256Identity::generate()), Arc::new(NoFacts));
        let wire = peer_engine.announce_wire().unwrap();

        let mut carrier = Carrier::radio("now", "aa:bb:cc:dd:ee:07", DiscoveryPacketKind::ActivePublish);
        carrier.rssi_dbm = Some(-42);
        carrier.channel = Some(6);
        assert!(matches!(
            host_engine.on_datagram(&carrier, &wire),
            dmesh_discovery::Received::Announce { is_new: true, .. }
        ));

        let written = sync_engine_to_discovery_dir(&host_engine, dir.path(), "lmesh").unwrap();
        assert_eq!(written, 1);

        let lmesh_dir = dir.path().join("lmesh");
        let files: Vec<_> = std::fs::read_dir(&lmesh_dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        assert_eq!(files.len(), 1);
        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&files[0]).unwrap()).unwrap();
        assert_eq!(parsed["endpoint"], serde_json::json!("espnow://aa:bb:cc:dd:ee:07"));
        assert!(parsed["raw_announce"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(parsed["paths"][0]["source"], serde_json::json!("lmesh"));
        assert_eq!(parsed["paths"][0]["bearer"], serde_json::json!("now"));
        assert_eq!(parsed["paths"][0]["rssi_dbm"], serde_json::json!(-42));

        // Clearing the engine prunes the stale writer file.
        host_engine.clear_devices();
        let written_after = sync_engine_to_discovery_dir(&host_engine, dir.path(), "lmesh").unwrap();
        assert_eq!(written_after, 0);
        let files_after: Vec<_> = std::fs::read_dir(&lmesh_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert!(files_after.is_empty());
    }

    #[test]
    fn load_or_ephemeral_identity_falls_back_on_unwritable_path() {
        let from_none = load_or_ephemeral_identity(None);
        assert!(!from_none.public_key().is_empty());

        let from_unwritable =
            load_or_ephemeral_identity(Some(Path::new("/dev/null/impossible/key.pem")));
        assert!(!from_unwritable.public_key().is_empty());
    }

}

use crate::rpc_router::{
    TelemetryMemoryResponse, TelemetryNanResponse, TelemetryNowResponse, TelemetryQuicResponse,
    TelemetryUdp6Response, TelemetryWifiLinkResponse,
};
