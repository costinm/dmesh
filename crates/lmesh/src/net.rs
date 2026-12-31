//! Host network management, BSSID signal checks/roaming, stable IPv6
//! link-local configuration, static IPv4/IPv6 addressing, power-save control,
//! and optional non-blocking DHCP.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use dmesh_rawnan::linux::{
    IFF_LOWER_UP, Nl80211Socket, ensure_link_local_address, ensure_stable_link_local_address,
    get_link_flags, iface_mac, ifindex, link_local_from_device_id, link_local_from_host_index,
    link_local_from_mac, link_up_confirmed, list_interface_ipv4_addresses,
    ready_link_local_address, replace_ipv4_default_route, replace_ipv6_default_route,
    set_ipv4_address, set_ipv6_address,
};
use lmesh_wifi::mesh_core::LocalDiscovery;
use lmesh_wifi::{
    InfrastructureProfile, NetworkPolicy, auto_ipv4_for_hostname, host_index_from_hostname,
};

pub const DEFAULT_STRONG_ENOUGH_DBM: i8 = -55;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoamPolicy {
    pub rssi_threshold_dbm: i8,
    pub hysteresis_dbm: u8,
    pub min_roam_interval: Duration,
    pub strong_enough_dbm: i8,
}

impl From<&NetworkPolicy> for RoamPolicy {
    fn from(policy: &NetworkPolicy) -> Self {
        Self {
            rssi_threshold_dbm: policy.roam_rssi_threshold_dbm,
            hysteresis_dbm: policy.roam_hysteresis_dbm,
            min_roam_interval: Duration::from_secs(policy.roam_interval_secs),
            strong_enough_dbm: DEFAULT_STRONG_ENOUGH_DBM,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScanBssCandidate {
    pub bssid: [u8; 6],
    pub ssid: String,
    pub frequency_mhz: u32,
    pub channel: u8,
    pub signal_dbm: i8,
    pub seen_ms_ago: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoamEvaluation {
    pub current_bssid: Option<[u8; 6]>,
    pub current_rssi_dbm: Option<i8>,
    pub best_bssid: Option<[u8; 6]>,
    pub best_rssi_dbm: Option<i8>,
    pub best_freq_mhz: Option<u32>,
    pub should_switch: bool,
    pub reason: String,
    pub candidates: Vec<ScanBssCandidate>,
}

/// Evaluate visible BSSIDs for `ssid` and decide whether to roam.
pub fn evaluate_bssid_roam(
    ssid: &str,
    current_bssid: Option<[u8; 6]>,
    current_rssi: Option<i8>,
    raw_candidates: &[ScanBssCandidate],
    policy: &RoamPolicy,
    last_roam_at: Option<Instant>,
    now: Instant,
    force: bool,
    pinned: bool,
) -> RoamEvaluation {
    let mut by_bssid: BTreeMap<[u8; 6], ScanBssCandidate> = BTreeMap::new();
    for entry in raw_candidates {
        if entry.ssid != ssid {
            continue;
        }
        match by_bssid.get(&entry.bssid) {
            Some(prev)
                if prev.signal_dbm > entry.signal_dbm
                    || (prev.signal_dbm == entry.signal_dbm
                        && prev.seen_ms_ago <= entry.seen_ms_ago) => {}
            _ => {
                by_bssid.insert(entry.bssid, entry.clone());
            }
        }
    }
    let mut candidates: Vec<ScanBssCandidate> = by_bssid.into_values().collect();
    candidates.sort_by(|a, b| {
        b.signal_dbm
            .cmp(&a.signal_dbm)
            .then_with(|| a.seen_ms_ago.cmp(&b.seen_ms_ago))
            .then_with(|| a.bssid.cmp(&b.bssid))
    });

    let effective_current_rssi = current_rssi.or_else(|| {
        current_bssid.and_then(|cur| {
            candidates
                .iter()
                .find(|c| c.bssid == cur)
                .map(|c| c.signal_dbm)
        })
    });

    let Some(best) = candidates.first().cloned() else {
        return RoamEvaluation {
            current_bssid,
            current_rssi_dbm: effective_current_rssi,
            best_bssid: None,
            best_rssi_dbm: None,
            best_freq_mhz: None,
            should_switch: false,
            reason: "no_candidates".to_owned(),
            candidates,
        };
    };

    let (should_switch, reason) = if pinned && !force {
        (false, "pinned")
    } else if Some(best.bssid) == current_bssid {
        (false, "already_best")
    } else if force {
        (true, "roam_recommended")
    } else if last_roam_at
        .is_some_and(|at| now.saturating_duration_since(at) < policy.min_roam_interval)
    {
        (false, "cooldown")
    } else {
        match effective_current_rssi {
            None => (true, "roam_recommended"),
            Some(cur_rssi) => {
                let gain = i16::from(best.signal_dbm) - i16::from(cur_rssi);
                let min_gain = if cur_rssi > policy.strong_enough_dbm {
                    i16::from(policy.hysteresis_dbm) + 6
                } else {
                    i16::from(policy.hysteresis_dbm)
                };
                if cur_rssi <= policy.rssi_threshold_dbm && gain >= min_gain {
                    (true, "roam_recommended")
                } else {
                    (false, "below_threshold")
                }
            }
        }
    };

    RoamEvaluation {
        current_bssid,
        current_rssi_dbm: effective_current_rssi,
        best_bssid: Some(best.bssid),
        best_rssi_dbm: Some(best.signal_dbm),
        best_freq_mhz: Some(best.frequency_mhz),
        should_switch,
        reason: reason.to_owned(),
        candidates,
    }
}

/// Choose the highest-priority visible STA profile from `profiles` and
/// `visible_bss`, returning the selected profile and strongest matching BSS.
/// When `visible_bss` is empty (scan unavailable), picks the highest-priority
/// profile so STA association can be attempted once before falling back.
pub fn select_best_configured_network<'a>(
    profiles: &'a [InfrastructureProfile],
    visible_bss: &[ScanBssCandidate],
    prefer_ssid: Option<&str>,
) -> Option<(&'a InfrastructureProfile, Option<ScanBssCandidate>)> {
    if profiles.is_empty() {
        return None;
    }
    if let Some(pref) = prefer_ssid.filter(|s| !s.is_empty())
        && let Some(profile) = profiles.iter().find(|p| p.ssid() == pref)
    {
        let best_bss = visible_bss
            .iter()
            .filter(|b| b.ssid == pref)
            .max_by_key(|b| b.signal_dbm)
            .cloned();
        if best_bss.is_some() || visible_bss.is_empty() {
            return Some((profile, best_bss));
        }
    }
    if visible_bss.is_empty() {
        return profiles
            .iter()
            .enumerate()
            .max_by(|(idx_a, a), (idx_b, b)| {
                a.priority()
                    .unwrap_or(0)
                    .cmp(&b.priority().unwrap_or(0))
                    .then_with(|| idx_b.cmp(idx_a))
            })
            .map(|(_, p)| (p, None));
    }
    let mut best: Option<(i32, i8, usize, &InfrastructureProfile, ScanBssCandidate)> = None;
    for (idx, profile) in profiles.iter().enumerate() {
        let Some(strongest) = visible_bss
            .iter()
            .filter(|b| b.ssid == profile.ssid())
            .max_by_key(|b| b.signal_dbm)
            .cloned()
        else {
            continue;
        };
        let prio = profile.priority().unwrap_or(0);
        let replace = match &best {
            None => true,
            Some((best_prio, best_sig, best_idx, _, _)) => {
                (prio, strongest.signal_dbm, std::cmp::Reverse(idx))
                    > (*best_prio, *best_sig, std::cmp::Reverse(*best_idx))
            }
        };
        if replace {
            best = Some((prio, strongest.signal_dbm, idx, profile, strongest));
        }
    }
    best.map(|(_, _, _, p, bss)| (p, Some(bss)))
}

#[derive(Clone, Debug, Default)]
pub struct BaselineResult {
    pub link_local_v6: Option<Ipv6Addr>,
    #[allow(dead_code)]
    pub power_save: Option<bool>,
}

#[derive(Clone, Debug, Default)]
pub struct IpOverrides {
    pub link_local_v6: Option<String>,
    pub ipv4: Option<String>,
    pub auto_ipv4: Option<bool>,
    pub gateway_v4: Option<String>,
    pub ipv6: Option<String>,
    pub gateway_v6: Option<String>,
    pub dhcp: Option<bool>,
}

#[derive(Clone, Debug, Default)]
pub struct IpApplyResult {
    pub link_local_v6: Option<Ipv6Addr>,
    pub ipv4: Option<String>,
    pub gateway_v4: Option<String>,
    pub dhcp_started: bool,
}

fn link_carrier_up(iface: &str) -> bool {
    ifindex(iface)
        .ok()
        .and_then(|idx| get_link_flags(idx as i32).ok())
        .is_some_and(|flags| (flags & (IFF_LOWER_UP | libc::IFF_RUNNING as u32)) != 0)
}

/// Watch `NETLINK_ROUTE` (`RTNLGRP_LINK`) asynchronously and wake `notify` when
/// the owned netdev appears, disappears, is replaced, or loses carrier.
pub fn spawn_link_watcher(iface: String, notify: Arc<tokio::sync::Notify>) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        tracing::debug!(%iface, "lmesh_link_watcher_skipped_no_tokio_runtime");
        return;
    };

    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        let error = std::io::Error::last_os_error();
        tracing::debug!(%iface, %error, "lmesh_link_watcher_socket_failed");
        return;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    addr.nl_groups = libc::RTMGRP_LINK as u32;
    let bind_rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if bind_rc < 0 {
        let error = std::io::Error::last_os_error();
        tracing::debug!(%iface, %error, "lmesh_link_watcher_bind_failed");
        return;
    }

    // SAFETY: `fd` is an exclusively owned `OwnedFd` just opened in this function and remains open until `AsyncFd` is dropped.
    let async_fd = match unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) } {
        Ok(afd) => afd,
        Err(error) => {
            tracing::debug!(%iface, %error, "lmesh_link_watcher_asyncfd_failed");
            return;
        }
    };

    let mut index = ifindex(&iface).ok();
    let mut carrier = link_carrier_up(&iface);
    handle.spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok(mut guard) = async_fd.readable().await else {
                break;
            };
            let mut got_event = false;
            let mut fatal = false;
            loop {
                let n = unsafe {
                    libc::recv(
                        async_fd.as_raw_fd(),
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                if n > 0 {
                    got_event = true;
                } else if n == 0 {
                    fatal = true;
                    break;
                } else {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::WouldBlock {
                        break;
                    }
                    if err.raw_os_error() == Some(libc::ENOBUFS) {
                        got_event = true;
                        continue;
                    }
                    fatal = true;
                    break;
                }
            }
            guard.clear_ready();
            if got_event {
                let current = ifindex(&iface).ok();
                let current_carrier = link_carrier_up(&iface);
                if current != index || (carrier && !current_carrier) {
                    notify.notify_one();
                }
                index = current;
                carrier = current_carrier;
            }
            if fatal {
                break;
            }
        }
    });
}

/// Compute the deterministic IPv6 link-local address for `iface`.
pub fn compute_stable_link_local(
    iface: &str,
    scheme_override: Option<&str>,
    policy: &NetworkPolicy,
    device_id: &[u8; 16],
    hostname: Option<&str>,
) -> anyhow::Result<Ipv6Addr> {
    let spec = scheme_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(policy.ipv6_link_local.as_deref())
        .unwrap_or("eui64")
        .trim();
    if spec.eq_ignore_ascii_case("device_id") {
        return link_local_from_device_id(device_id)
            .ok_or_else(|| anyhow::anyhow!("device_id too short for link-local derivation"));
    }
    if spec.eq_ignore_ascii_case("host_index") {
        if let Some(addr) = hostname
            .and_then(host_index_from_hostname)
            .and_then(link_local_from_host_index)
        {
            return Ok(addr);
        }
        return link_local_from_device_id(device_id)
            .or_else(|| iface_mac(iface).ok().map(link_local_from_mac))
            .ok_or_else(|| anyhow::anyhow!("cannot derive host_index or fallback link-local"));
    }
    if spec.eq_ignore_ascii_case("eui64") {
        return iface_mac(iface).map(link_local_from_mac);
    }
    let addr: Ipv6Addr = spec
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid link-local IPv6 {spec:?}: {e}"))?;
    if !addr.is_unicast_link_local() {
        anyhow::bail!("address {addr} is not a unicast IPv6 link-local address");
    }
    Ok(addr)
}

pub fn set_interface_power_save(iface: &str, enabled: bool) -> Result<bool, String> {
    let idx = ifindex(iface).map_err(|e| format!("{e:#}"))?;
    let socket = Nl80211Socket::open().map_err(|e| format!("{e:#}"))?;
    socket
        .set_power_save(idx, enabled)
        .map_err(|e| format!("{e:#}"))?;
    Ok(socket.get_power_save(idx).unwrap_or(enabled))
}

pub fn query_interface_power_save(iface: &str) -> Option<bool> {
    let idx = ifindex(iface).ok()?;
    Nl80211Socket::open().ok()?.get_power_save(idx).ok()
}

pub fn ensure_interface_link_local(
    iface: &str,
    scheme_override: Option<&str>,
    policy: &NetworkPolicy,
    device_id: &[u8; 16],
    hostname: Option<&str>,
    discovery: &Arc<LocalDiscovery>,
) -> Option<Ipv6Addr> {
    let ll = match compute_stable_link_local(iface, scheme_override, policy, device_id, hostname) {
        Ok(target) => match ensure_stable_link_local_address(iface, target) {
            Ok(ready) => Some(ready),
            Err(error) => {
                tracing::debug!(
                    iface = %iface,
                    %target,
                    error = %format!("{error:#}"),
                    "lmesh_stable_link_local_fallback"
                );
                ensure_link_local_address(iface)
                    .ok()
                    .and_then(|s| s.parse::<Ipv6Addr>().ok())
                    .or_else(|| ready_link_local_address(iface))
            }
        },
        Err(_) => ensure_link_local_address(iface)
            .ok()
            .and_then(|s| s.parse::<Ipv6Addr>().ok())
            .or_else(|| ready_link_local_address(iface)),
    };
    if let Some(addr) = ll {
        discovery.set_fallback_link_local_v6(Some(addr));
    }
    ll
}

/// Bring interface up, configure stable IPv6 link-local, register it with
/// discovery, and apply power-save policy (default off).
pub fn apply_interface_baseline(
    iface: &str,
    policy: &NetworkPolicy,
    device_id: &[u8; 16],
    hostname: Option<&str>,
    discovery: &Arc<LocalDiscovery>,
) -> BaselineResult {
    let _ = link_up_confirmed(iface, 3);
    let link_local_v6 =
        ensure_interface_link_local(iface, None, policy, device_id, hostname, discovery);
    let power_save = match set_interface_power_save(iface, policy.power_save) {
        Ok(actual) => Some(actual),
        Err(error) => {
            tracing::debug!(iface = %iface, %error, "lmesh_power_save_unavailable");
            query_interface_power_save(iface)
        }
    };
    BaselineResult {
        link_local_v6,
        power_save,
    }
}

pub fn parse_cidr_v4(text: &str, default_prefix: u8) -> Result<(Ipv4Addr, u8), String> {
    let trimmed = text.trim();
    if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
        let ip: Ipv4Addr = ip_str
            .trim()
            .parse()
            .map_err(|e| format!("invalid IPv4 address {ip_str:?}: {e}"))?;
        let prefix: u8 = prefix_str
            .trim()
            .parse()
            .map_err(|e| format!("invalid IPv4 prefix {prefix_str:?}: {e}"))?;
        if prefix > 32 {
            return Err(format!("IPv4 prefix {prefix} exceeds 32"));
        }
        Ok((ip, prefix))
    } else {
        let ip: Ipv4Addr = trimmed
            .parse()
            .map_err(|e| format!("invalid IPv4 address {trimmed:?}: {e}"))?;
        Ok((ip, default_prefix.min(32)))
    }
}

pub fn parse_cidr_v6(text: &str, default_prefix: u8) -> Result<(Ipv6Addr, u8), String> {
    let trimmed = text.trim();
    if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
        let ip: Ipv6Addr = ip_str
            .trim()
            .parse()
            .map_err(|e| format!("invalid IPv6 address {ip_str:?}: {e}"))?;
        let prefix: u8 = prefix_str
            .trim()
            .parse()
            .map_err(|e| format!("invalid IPv6 prefix {prefix_str:?}: {e}"))?;
        if prefix > 128 {
            return Err(format!("IPv6 prefix {prefix} exceeds 128"));
        }
        Ok((ip, prefix))
    } else {
        let ip: Ipv6Addr = trimmed
            .parse()
            .map_err(|e| format!("invalid IPv6 address {trimmed:?}: {e}"))?;
        Ok((ip, default_prefix.min(128)))
    }
}

fn write_resolv_conf_best_effort(servers: &[IpAddr]) {
    if servers.is_empty() {
        return;
    }
    let path = std::env::var_os("LMESH_RESOLV_CONF")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            lmesh_wifi::load_network_config(None)
                .ok()
                .flatten()
                .and_then(|creds| creds.policy().resolv_conf.clone())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from("/run/mesh/lmesh/resolv.conf"));
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut content = String::new();
    for server in servers {
        content.push_str("nameserver ");
        content.push_str(&server.to_string());
        content.push('\n');
    }
    if let Err(error) = replace_resolver(&path, &content) {
        tracing::debug!(path = %path.display(), %error, "lmesh_resolv_conf_skipped");
    }
}

fn replace_resolver(path: &std::path::Path, content: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let tmp = path.with_extension(format!("tmp-{:016x}", rand::random::<u64>()));
    let mut file = std::fs::File::create_new(&tmp)?;
    let result = (|| {
        file.write_all(content.as_bytes())?;
        file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(tmp);
    }
    result
}

// BusyBox invokes this executable as its lease hook. Never flush static
// addresses on the initial `deconfig` event.
pub fn dhcp_event(iface: &str) -> anyhow::Result<()> {
    use std::env::{args, var};
    anyhow::ensure!(var("interface")? == iface, "unexpected DHCP interface");
    if !matches!(args().nth(1).as_deref(), Some("bound" | "renew")) {
        return Ok(());
    }
    let ip = var("ip")?.parse::<Ipv4Addr>()?;
    let mask = u32::from(var("subnet")?.parse::<Ipv4Addr>()?);
    anyhow::ensure!(
        mask.leading_ones() + mask.trailing_zeros() == 32,
        "invalid DHCP netmask"
    );
    set_ipv4_address(iface, ip, mask.leading_ones() as u8).map_err(anyhow::Error::msg)?;
    if let Some(router) = var("router").unwrap_or_default().split_whitespace().next() {
        replace_ipv4_default_route(iface, router.parse()?, true).map_err(anyhow::Error::msg)?;
    }
    let dns = var("dns")
        .unwrap_or_default()
        .split_whitespace()
        .filter_map(|s| s.parse().ok())
        .collect::<Vec<_>>();
    write_resolv_conf_best_effort(&dns);
    Ok(())
}

fn spawn_optional_dhcp(iface: String) -> bool {
    use std::sync::atomic::{AtomicBool, Ordering};
    static RUNNING: AtomicBool = AtomicBool::new(false);
    let Ok(hook) = std::env::current_exe() else {
        return false;
    };
    if RUNNING.swap(true, Ordering::AcqRel) {
        return false;
    }
    let child = Command::new("udhcpc")
        .args(["-n", "-q", "-f", "-i", &iface, "-s"])
        .arg(hook)
        .env("LMESH_UDHCPC_IFACE", &iface)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        RUNNING.store(false, Ordering::Release);
        tracing::warn!(%iface, "lmesh_dhcp_spawn_failed");
        return false;
    };
    std::thread::spawn(move || {
        let result = child.wait();
        RUNNING.store(false, Ordering::Release);
        match result {
            Ok(status) => {
                tracing::info!(iface = %iface, success = status.success(), "lmesh_dhcp_finished");
            }
            Err(error) => {
                tracing::debug!(iface = %iface, %error, "lmesh_dhcp_failed_ignored");
            }
        }
    });
    true
}

/// Apply stable IPv6 link-local, optional static IPv4 (explicit or hostname
/// matched), optional default gateways, best-effort DNS, and optional non-blocking DHCP.
pub fn apply_ip_configuration(
    iface: &str,
    profile: Option<&InfrastructureProfile>,
    policy: &NetworkPolicy,
    hostname: Option<&str>,
    device_id: &[u8; 16],
    discovery: &Arc<LocalDiscovery>,
    overrides: IpOverrides,
) -> Result<IpApplyResult, String> {
    let link_local_v6 = ensure_interface_link_local(
        iface,
        overrides.link_local_v6.as_deref(),
        policy,
        device_id,
        hostname,
        discovery,
    );

    let ipv4_pair = if let Some(ref explicit) = overrides.ipv4 {
        if explicit.trim().is_empty() {
            None
        } else {
            Some(parse_cidr_v4(explicit, policy.ipv4_prefix)?)
        }
    } else if let Some(p) = profile
        && let Some(pair) = p.resolve_ipv4(hostname, policy)
    {
        Some(pair)
    } else if overrides.auto_ipv4.unwrap_or(policy.ipv4_auto)
        && let Some(name) = hostname
    {
        auto_ipv4_for_hostname(name, policy.ipv4_auto_base, policy.ipv4_prefix)
    } else {
        None
    };

    let mut applied_ipv4 = None;
    if let Some((ip, prefix)) = ipv4_pair {
        set_ipv4_address(iface, ip, prefix)?;
        applied_ipv4 = Some(format!("{ip}/{prefix}"));
    } else if let Some((ip, prefix)) = list_interface_ipv4_addresses(iface).into_iter().next() {
        applied_ipv4 = Some(format!("{ip}/{prefix}"));
    }

    let gw_v4 = if let Some(ref explicit_gw) = overrides.gateway_v4 {
        if explicit_gw.trim().is_empty() {
            None
        } else {
            Some(
                explicit_gw
                    .trim()
                    .parse::<Ipv4Addr>()
                    .map_err(|e| format!("invalid gateway_v4 {explicit_gw:?}: {e}"))?,
            )
        }
    } else if let Some(p) = profile {
        p.resolve_ipv4_gateway(policy)
    } else if let Some(IpAddr::V4(gw)) = policy.default_gateway {
        Some(gw)
    } else {
        None
    };

    let mut applied_gw_v4 = None;
    if let Some(gw) = gw_v4 {
        replace_ipv4_default_route(iface, gw, true)?;
        applied_gw_v4 = Some(gw.to_string());
    }

    let ipv6_pair = if let Some(ref explicit_v6) = overrides.ipv6 {
        if explicit_v6.trim().is_empty() {
            None
        } else {
            Some(parse_cidr_v6(explicit_v6, 64)?)
        }
    } else {
        profile.and_then(|p| p.resolve_ipv6())
    };
    if let Some((ip6, prefix6)) = ipv6_pair {
        set_ipv6_address(iface, ip6, prefix6, false)?;
    }

    let gw_v6 = if let Some(ref explicit_gw6) = overrides.gateway_v6 {
        if explicit_gw6.trim().is_empty() {
            None
        } else {
            Some(
                explicit_gw6
                    .trim()
                    .parse::<Ipv6Addr>()
                    .map_err(|e| format!("invalid gateway_v6 {explicit_gw6:?}: {e}"))?,
            )
        }
    } else if let Some(p) = profile {
        p.resolve_ipv6_gateway(policy)
    } else if let Some(IpAddr::V6(gw)) = policy.default_gateway {
        Some(gw)
    } else {
        None
    };
    if let Some(gw6) = gw_v6 {
        replace_ipv6_default_route(iface, gw6)?;
    }

    let dns = profile
        .map(|p| p.dns_servers(policy))
        .unwrap_or(&policy.dns);
    write_resolv_conf_best_effort(dns);

    let wants_dhcp = overrides.dhcp.unwrap_or_else(|| {
        profile
            .map(|p| p.dhcp_enabled(policy))
            .unwrap_or(policy.dhcp)
    });
    let dhcp_started = if wants_dhcp {
        spawn_optional_dhcp(iface.to_owned())
    } else {
        false
    };

    Ok(IpApplyResult {
        link_local_v6,
        ipv4: applied_ipv4,
        gateway_v4: applied_gw_v4,
        dhcp_started,
    })
}

pub fn format_mac(mac: [u8; 6]) -> String {
    lmesh_wpa::format_mac(mac)
}

pub fn parse_mac_addr(text: &str) -> Option<[u8; 6]> {
    lmesh_wpa::parse_mac(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "run in a disposable network namespace with iproute2"]
    async fn owned_link_wakes_only_on_arrival_and_removal() {
        let ip = |args: &[&str]| {
            assert!(
                Command::new("ip")
                    .arg("link")
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        let notify = Arc::new(tokio::sync::Notify::new());
        let changed = || tokio::time::timeout(Duration::from_secs(1), notify.notified());
        let quiet = || tokio::time::timeout(Duration::from_millis(100), notify.notified());
        spawn_link_watcher("wlan77".into(), notify.clone());
        ip(&["add", "wlan77mon", "type", "dummy"]);
        assert!(quiet().await.is_err());
        ip(&["add", "wlan77", "type", "dummy"]);
        changed().await.unwrap();
        ip(&["set", "wlan77", "up"]);
        assert_eq!(
            link_up_confirmed("wlan77", 1)["attempts"],
            serde_json::json!([])
        );
        assert!(quiet().await.is_err());
        ip(&["del", "wlan77"]);
        changed().await.unwrap();
    }

    fn bss(bssid_last: u8, ssid: &str, freq: u32, rssi: i8) -> ScanBssCandidate {
        ScanBssCandidate {
            bssid: [0x60, 0xe3, 0x27, 0xfb, 0x80, bssid_last],
            ssid: ssid.to_owned(),
            frequency_mhz: freq,
            channel: 44,
            signal_dbm: rssi,
            seen_ms_ago: 100,
        }
    }

    #[test]
    fn resolver_replaces_the_file_without_truncating_readers() {
        use std::io::Read;
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("resolv-{:016x}", rand::random::<u64>()));
        replace_resolver(&path, "old").unwrap();
        let mut old = std::fs::File::open(&path).unwrap();
        replace_resolver(&path, "new").unwrap();
        let mut contents = String::new();
        old.read_to_string(&mut contents).unwrap();
        assert_eq!(contents, "old");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn roam_evaluation_respects_hysteresis_cooldown_and_force() {
        let policy = RoamPolicy {
            rssi_threshold_dbm: -72,
            hysteresis_dbm: 8,
            min_roam_interval: Duration::from_secs(60),
            strong_enough_dbm: -55,
        };
        let now = Instant::now();
        let cur = [0x60, 0xe3, 0x27, 0xfb, 0x80, 0x11];
        let candidates = vec![
            bss(0x11, "costin", 5220, -77),
            bss(0x22, "costin", 5220, -56),
            bss(0x33, "other", 2437, -40),
        ];

        // Triggers roam when current <= -72 and gain >= 8
        let eval = evaluate_bssid_roam(
            "costin",
            Some(cur),
            Some(-77),
            &candidates,
            &policy,
            None,
            now,
            false,
            false,
        );
        assert!(eval.should_switch);
        assert_eq!(eval.reason, "roam_recommended");
        assert_eq!(eval.best_bssid, Some([0x60, 0xe3, 0x27, 0xfb, 0x80, 0x22]));
        assert_eq!(eval.candidates.len(), 2);
        let better = [bss(0x22, "costin", 5220, -52)];
        for (rssi, expected) in [(-60, false), (-71, false), (-72, true)] {
            let eval = evaluate_bssid_roam(
                "costin",
                Some(cur),
                Some(rssi),
                &better,
                &policy,
                None,
                now,
                false,
                false,
            );
            assert_eq!(eval.should_switch, expected);
        }

        // Cooldown suppresses roam unless forced
        let cooled = evaluate_bssid_roam(
            "costin",
            Some(cur),
            Some(-77),
            &candidates,
            &policy,
            Some(now - Duration::from_secs(10)),
            now,
            false,
            false,
        );
        assert!(!cooled.should_switch);
        assert_eq!(cooled.reason, "cooldown");

        let forced = evaluate_bssid_roam(
            "costin",
            Some(cur),
            Some(-77),
            &candidates,
            &policy,
            Some(now - Duration::from_secs(10)),
            now,
            true,
            true,
        );
        assert!(forced.should_switch);
        assert_eq!(forced.reason, "roam_recommended");

        // Strong enough (-50) avoids churn for marginal +9 dBm gain
        let strong = vec![
            bss(0x11, "costin", 5220, -50),
            bss(0x22, "costin", 5220, -41),
        ];
        let keep = evaluate_bssid_roam(
            "costin",
            Some(cur),
            Some(-50),
            &strong,
            &policy,
            None,
            now,
            false,
            false,
        );
        assert!(!keep.should_switch);
        assert_eq!(keep.reason, "below_threshold");

        // Already on best BSSID
        let best = [0x60, 0xe3, 0x27, 0xfb, 0x80, 0x22];
        let already = evaluate_bssid_roam(
            "costin",
            Some(best),
            Some(-56),
            &candidates,
            &policy,
            None,
            now,
            true,
            false,
        );
        assert!(!already.should_switch);
        assert_eq!(already.reason, "already_best");
    }

    #[test]
    fn select_best_configured_network_prefers_priority_and_visible_signal() {
        let dir = std::env::temp_dir().join(format!(
            "lmesh-net-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("net.toml");
        std::fs::write(
            &path,
            r#"
[[networks]]
ssid = "backup"
password = "password-1"
priority = 10

[[networks]]
ssid = "costin"
password = "password-2"
priority = 100
"#,
        )
        .unwrap();
        let creds = lmesh_wifi::load_infrastructure_credentials(&path)
            .unwrap()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let visible = vec![
            bss(0x11, "backup", 2437, -45),
            bss(0x22, "costin", 5220, -68),
        ];
        let (chosen, chosen_bss) =
            select_best_configured_network(creds.profiles(), &visible, None).unwrap();
        assert_eq!(chosen.ssid(), "costin");
        assert_eq!(chosen_bss.unwrap().bssid[5], 0x22);

        // When no configured SSID is visible in non-empty scan, return None -> triggers quasi-open AP fallback
        let unrelated = vec![bss(0x99, "neighbor", 2412, -50)];
        assert!(select_best_configured_network(creds.profiles(), &unrelated, None).is_none());
    }

    #[test]
    fn compute_stable_link_local_schemes_and_validation() {
        let policy = NetworkPolicy::default();
        let device_id = [
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88,
        ];
        let by_id =
            compute_stable_link_local("nonexistent0", Some("device_id"), &policy, &device_id, None)
                .unwrap();
        assert!(by_id.is_unicast_link_local());
        assert_eq!(
            by_id,
            compute_stable_link_local("nonexistent0", Some("device_id"), &policy, &device_id, None)
                .unwrap()
        );

        let by_host = compute_stable_link_local(
            "nonexistent0",
            Some("host_index"),
            &policy,
            &device_id,
            Some("host17"),
        )
        .unwrap();
        assert_eq!(by_host, "fe80::11".parse::<Ipv6Addr>().unwrap());

        let explicit = compute_stable_link_local(
            "nonexistent0",
            Some("fe80::42"),
            &policy,
            &device_id,
            Some("host4"),
        )
        .unwrap();
        assert_eq!(explicit, "fe80::42".parse::<Ipv6Addr>().unwrap());

        let err = compute_stable_link_local(
            "nonexistent0",
            Some("2001:db8::1"),
            &policy,
            &device_id,
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("link-local"));
    }

    #[test]
    fn parse_cidr_v4_and_v6_accept_with_or_without_prefix() {
        assert_eq!(
            parse_cidr_v4("192.168.0.17/22", 24).unwrap(),
            (Ipv4Addr::new(192, 168, 0, 17), 22)
        );
        assert_eq!(
            parse_cidr_v4("193.168.0.4", 22).unwrap(),
            (Ipv4Addr::new(193, 168, 0, 4), 22)
        );
        assert!(parse_cidr_v4("192.168.0.1/33", 24).is_err());

        assert_eq!(
            parse_cidr_v6("fe80::4/64", 64).unwrap(),
            ("fe80::4".parse::<Ipv6Addr>().unwrap(), 64)
        );
        assert_eq!(
            parse_cidr_v6("fd00::10", 64).unwrap(),
            ("fd00::10".parse::<Ipv6Addr>().unwrap(), 64)
        );
        assert!(parse_cidr_v6("fe80::4/129", 64).is_err());
    }
}
