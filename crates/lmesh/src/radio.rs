//! The Wi-Fi radio of this node: `rawnan`'s raw bearer (open AP on the shared channel +
//! monitor, carrying NOW and NAN), started from the configured WLAN and wired to the
//! discovery engine and the registry. No `lmesh-wifi` is involved.
//!
//! Linux implements the common API only: `transport.set` (NAN mode),
//! `discovery.active`, `nan.wakeup` and `telemetry.nan_status`. Discovery is the same
//! request and the same announce on every medium (UDP multicast, NAN, NOW); the radio
//! answers a request that arrives on NOW, like it does on UDP.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::net::{
    IpOverrides, RoamPolicy, ScanBssCandidate, apply_interface_baseline, apply_ip_configuration,
    evaluate_bssid_roam, format_mac, parse_mac_addr, query_interface_power_save,
    select_best_configured_network, set_interface_power_save,
};
use dmesh_discovery::discovery::DiscoveryPacketKind;
use dmesh_discovery::{Carrier, Engine, Received};
use dmesh_rawnan::linux::{
    DEFAULT_SSID, NL80211_IFTYPE_AP, NL80211_IFTYPE_STATION, NanAnnounce, NanPacketKind,
    Nl80211Socket, NowKind, Observer, Radio, RadioConfig, SHARED_CHANNEL, channel_to_freq,
    ensure_link_local_address, freq_to_channel, has_ipv6_default_route, has_ready_global_ipv6,
    iface_mac, ifindex, link_state_result, link_up_confirmed, list_interface_ipv4_addresses,
    ready_link_local_address, send_ipv6_router_solicitation,
};
use dmesh_rawnan::raw_wifi::{
    RAW_WIFI_SCAN_MAX_RECORDS, RawWifiScanEntry, RawWifiScanRequest, RawWifiScanResponse,
    encode_raw_wifi_scan_response,
};
use lmesh_wifi::mesh_core::LocalDiscovery;
use lmesh_wifi::rpc_router::{
    Authorized, BssidCandidate, Call, CallContext, DiscoveryActiveRequest,
    DiscoveryActiveResponse, Handler, NetBssidCheckRequest, NetBssidCheckResponse,
    NetBssidSwitchRequest, NetBssidSwitchResponse, NetConfigureIpRequest, NetConfigureIpResponse,
    NetPowerSaveRequest, NetPowerSaveResponse, NetReconcileRequest, NetReconcileResponse,
    NetStatusRequest, NetStatusResponse, Registry, Reply, TelemetryNanRequest,
    TelemetryNanResponse, TelemetryNanStatusRequest, TelemetryNanStatusResponse,
    TelemetryNowRequest, TelemetryNowResponse, TelemetryUdp6Request, TelemetryUdp6Response,
    TelemetryWifiLinkRequest, TelemetryWifiLinkResponse, TransportSetRequest, TransportSetResponse,
    TypedHandler, methods,
};
use lmesh_wifi::{
    InfrastructureProfile, InfrastructureSecurity, NetworkPolicy, host_index_from_hostname,
    load_network_config, system_hostname,
};
use serde_json::json;

/// How often the interface state is re-checked and the NAN publish refreshed.
const MAINTAIN_INTERVAL: Duration = Duration::from_secs(10);
const SCAN_WAIT_TIMEOUT: Duration = Duration::from_secs(6);
const STA_STUCK_GRACE: Duration = Duration::from_secs(20);
const WEAK_SIGNAL_ROAM_CHECK_INTERVAL: Duration = Duration::from_secs(15);
const IPV6_RS_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(600);
const IPV6_RS_MIN_RETRY_SECS: u64 = 30;
const IPV6_RS_MAX_RETRY_SECS: u64 = 300;
/// `transport.set` mode values (`TransportKind` on the wire).
const MODE_OFF: u8 = 0;
const MODE_STA: u8 = 1;
const MODE_NAN: u8 = 6;
/// Default WPA2 passphrase for DMesh softAP when WPA2 AP mode is selected without an explicit passphrase.
const DEFAULT_AP_PASSPHRASE: &str = "dmesh-p2p";
/// Maximum Linux netdev interface name length (`IFNAMSIZ - 1`).
const MAX_IFACE_LEN: usize = 15;

#[derive(Clone, Debug, Eq, PartialEq)]
enum StaApMode {
    None,
    WpaP2p {
        go_iface: String,
        ssid: String,
        passphrase: String,
    },
    OpenAp {
        ap_iface: String,
        ssid: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum DesiredTransportMode {
    Off,
    Waiting,
    NanOpenAp,
    NanWpa2Ap {
        ssid: String,
        passphrase: String,
    },
    Sta {
        ssid: String,
        channel: u8,
        nan_coexist: bool,
        ap_mode: StaApMode,
    },
}

struct TransportRuntime {
    iface: String,
    mode: DesiredTransportMode,
    open_ap_vif: Option<String>,
    explicit_override: bool,
    power_save: Option<bool>,
    sta_network_id: Option<u32>,
    current_bssid: Option<[u8; 6]>,
    pinned_bssid: Option<[u8; 6]>,
    fallback_active: bool,
    last_roam_check: Option<Instant>,
    last_roam_switch: Option<Instant>,
    last_roam_reason: Option<String>,
    last_sta_retry: Option<Instant>,
    sta_unhealthy_since: Option<Instant>,
    last_rs_sent: Option<Instant>,
    rs_missing_attempts: u32,
    had_global_ipv6: bool,
    configured_ipv4: Option<String>,
    configured_gateway_v4: Option<String>,
    stable_link_local_v6: Option<String>,
    dhcp_started: bool,
    device_id: [u8; 16],
}

impl TransportRuntime {
    fn new(iface: String, configured: bool, device_id: [u8; 16]) -> Self {
        Self {
            iface,
            mode: if configured {
                DesiredTransportMode::NanOpenAp
            } else {
                DesiredTransportMode::Off
            },
            open_ap_vif: None,
            explicit_override: false,
            power_save: None,
            sta_network_id: None,
            current_bssid: None,
            pinned_bssid: None,
            fallback_active: false,
            last_roam_check: None,
            last_roam_switch: None,
            last_roam_reason: None,
            last_sta_retry: None,
            sta_unhealthy_since: None,
            last_rs_sent: None,
            rs_missing_attempts: 0,
            had_global_ipv6: false,
            configured_ipv4: None,
            configured_gateway_v4: None,
            stable_link_local_v6: None,
            dhcp_started: false,
            device_id,
        }
    }
}

struct RuntimeContext {
    state: Mutex<TransportRuntime>,
    supplicant: Mutex<Option<lmesh_wpa::WpaSupplicant>>,
    op_lock: Mutex<()>,
}

impl RuntimeContext {
    fn owned_iface(&self, requested: Option<&str>) -> Result<String, String> {
        let owned = self.lock_state().iface.clone();
        if let Some(name) = requested.filter(|s| !s.is_empty() && *s != owned) {
            return Err(format!("radio owns {owned}, not {name}"));
        }
        Ok(owned)
    }

    fn policy(&self, mut policy: NetworkPolicy) -> NetworkPolicy {
        if let Some(enabled) = self.lock_state().power_save {
            policy.power_save = enabled;
        }
        policy
    }

    fn new(iface: String, configured: bool, device_id: [u8; 16]) -> Self {
        Self {
            state: Mutex::new(TransportRuntime::new(iface, configured, device_id)),
            supplicant: Mutex::new(None),
            op_lock: Mutex::new(()),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, TransportRuntime> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_supplicant(&self) -> std::sync::MutexGuard<'_, Option<lmesh_wpa::WpaSupplicant>> {
        self.supplicant
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_op(&self) -> std::sync::MutexGuard<'_, ()> {
        self.op_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

fn open_ap_iface_name(iface: &str) -> String {
    let candidate = format!("{iface}ap");
    if candidate.len() <= MAX_IFACE_LEN {
        candidate
    } else {
        let keep = (MAX_IFACE_LEN - 2).min(iface.len());
        format!("{}ap", &iface[..keep])
    }
}

fn take_runtime_for_transition(
    runtime: &RuntimeContext,
) -> (
    DesiredTransportMode,
    Option<lmesh_wpa::WpaSupplicant>,
    Option<String>,
) {
    let (mode, open_ap_vif) = {
        let mut guard = runtime.lock_state();
        let mode = std::mem::replace(&mut guard.mode, DesiredTransportMode::Off);
        let open_ap_vif = guard.open_ap_vif.take();
        guard.sta_network_id = None;
        guard.current_bssid = None;
        guard.pinned_bssid = None;
        guard.fallback_active = false;
        guard.sta_unhealthy_since = None;
        guard.last_rs_sent = None;
        guard.rs_missing_attempts = 0;
        guard.had_global_ipv6 = false;
        guard.stable_link_local_v6 = None;
        guard.configured_ipv4 = None;
        guard.configured_gateway_v4 = None;
        guard.dhcp_started = false;
        (mode, open_ap_vif)
    };
    let supplicant = runtime.lock_supplicant().take();
    (mode, supplicant, open_ap_vif)
}

fn mode_state_label(mode: &DesiredTransportMode, fallback_active: bool) -> &'static str {
    if fallback_active {
        return "fallback_ap";
    }
    match mode {
        DesiredTransportMode::Off => "off",
        DesiredTransportMode::Waiting => "waiting",
        DesiredTransportMode::NanOpenAp => "nan_open_ap",
        DesiredTransportMode::NanWpa2Ap { .. } => "nan_wpa2_ap",
        DesiredTransportMode::Sta { .. } => "sta",
    }
}

fn build_wpa_network_profile(
    ssid: &str,
    security: InfrastructureSecurity,
    secret: Option<(&str, bool)>,
    bssid: Option<[u8; 6]>,
    priority: Option<i32>,
    bgscan: Option<String>,
) -> Result<lmesh_wpa::WpaNetworkProfile, String> {
    let wpa_sec = match security {
        InfrastructureSecurity::Open => lmesh_wpa::WpaSecurity::Open,
        InfrastructureSecurity::Wpa2Psk => lmesh_wpa::WpaSecurity::Wpa2Psk,
        InfrastructureSecurity::Wpa3Sae => lmesh_wpa::WpaSecurity::Wpa3Sae,
    };
    let psk = match security {
        InfrastructureSecurity::Open => None,
        InfrastructureSecurity::Wpa2Psk | InfrastructureSecurity::Wpa3Sae => {
            let (raw, is_hex) =
                secret.ok_or_else(|| format!("no WPA credentials found for SSID {ssid:?}"))?;
            if is_hex {
                if security == InfrastructureSecurity::Wpa3Sae
                    || !lmesh_wpa::is_valid_raw_hex_psk(raw)
                {
                    return Err(format!("invalid 64-hex PSK for SSID {ssid:?}"));
                }
                Some(lmesh_wpa::WpaPsk::RawHex(raw.to_owned()))
            } else {
                Some(lmesh_wpa::WpaPsk::Passphrase(raw.to_owned()))
            }
        }
    };
    Ok(lmesh_wpa::WpaNetworkProfile {
        ssid: ssid.as_bytes().to_vec(),
        security: wpa_sec,
        psk,
        bssid,
        priority,
        bgscan,
    })
}

fn scan_bss_nl80211(
    iface: &str,
    fresh: bool,
    force_if_empty: bool,
) -> Result<(Vec<ScanBssCandidate>, bool), String> {
    let index = ifindex(iface).map_err(|error| format!("{error:#}"))?;
    let socket = Nl80211Socket::open().map_err(|error| format!("{error:#}"))?;
    let info = socket
        .interface_info(index)
        .map_err(|error| format!("{error:#}"))?;
    let is_ap = info.iftype == Some(NL80211_IFTYPE_AP);

    let mut did_fresh = false;
    if fresh {
        match socket.trigger_scan_and_wait(index, is_ap, SCAN_WAIT_TIMEOUT) {
            Ok(_) => did_fresh = true,
            Err(error) => {
                tracing::debug!(iface = %iface, error = %format!("{error:#}"), "lmesh_scan_wait_unavailable");
                if socket.trigger_scan(index, is_ap).is_ok() {
                    did_fresh = true;
                    std::thread::sleep(Duration::from_millis(2_500));
                }
            }
        }
    }

    let mut bss_list = socket
        .scan_dump(index)
        .map_err(|error| format!("{error:#}"))?;
    if bss_list.is_empty() && force_if_empty && !did_fresh {
        let triggered = match socket.trigger_scan_and_wait(index, is_ap, SCAN_WAIT_TIMEOUT) {
            Ok(_) => true,
            Err(error) => {
                tracing::debug!(iface = %iface, error = %format!("{error:#}"), "lmesh_scan_wait_unavailable");
                if socket.trigger_scan(index, is_ap).is_ok() {
                    std::thread::sleep(Duration::from_millis(2_500));
                    true
                } else {
                    false
                }
            }
        };
        if triggered {
            did_fresh = true;
            bss_list = socket
                .scan_dump(index)
                .map_err(|error| format!("{error:#}"))?;
        }
    }

    let candidates = bss_list
        .into_iter()
        .map(|bss| ScanBssCandidate {
            bssid: bss.bssid,
            ssid: String::from_utf8_lossy(&bss.ssid).into_owned(),
            frequency_mhz: bss.frequency_mhz,
            channel: bss.channel,
            signal_dbm: bss.signal_dbm,
            seen_ms_ago: bss.seen_ms_ago,
        })
        .collect();
    Ok((candidates, did_fresh))
}

fn query_live_sta_telemetry(
    iface: &str,
) -> (Option<[u8; 6]>, Option<u32>, Option<i32>, Option<String>) {
    let wpa_path = wpa_runtime_dir().join(iface);
    if wpa_path.exists() {
        let client = lmesh_wpa::WpaClient::new(&wpa_path);
        if let Ok(raw_status) = client.command("STATUS", Duration::from_secs(1)) {
            let status = lmesh_wpa::parse_wpa_status(&raw_status);
            let mut rssi = None;
            let mut freq = status.freq_mhz;
            if let Ok(raw_poll) = client.command("SIGNAL_POLL", Duration::from_secs(1)) {
                let poll = lmesh_wpa::parse_signal_poll(&raw_poll);
                rssi = poll.rssi_dbm;
                freq = freq.or(poll.frequency_mhz);
            }
            return (status.bssid, freq, rssi, Some(status.wpa_state));
        }
    }
    if let Ok(idx) = ifindex(iface)
        && let Ok(socket) = Nl80211Socket::open()
    {
        let freq = socket.interface_info(idx).ok().and_then(|i| i.freq);
        let rssi = socket
            .station_dump(idx)
            .ok()
            .and_then(|s| s.into_iter().next())
            .and_then(|st| st.get("signal_dbm").and_then(serde_json::Value::as_i64))
            .and_then(|v| i32::try_from(v).ok());
        return (None, freq, rssi, None);
    }
    (None, None, None, None)
}

fn record_ip_result(runtime: &RuntimeContext, applied: &crate::net::IpApplyResult) {
    let mut guard = runtime.lock_state();
    if let Some(ll) = applied.link_local_v6 {
        guard.stable_link_local_v6 = Some(ll.to_string());
    }
    if applied.ipv4.is_some() {
        guard.configured_ipv4 = applied.ipv4.clone();
    }
    if applied.gateway_v4.is_some() {
        guard.configured_gateway_v4 = applied.gateway_v4.clone();
    }
    guard.dhcp_started = guard.dhcp_started || applied.dhcp_started;
}

fn cleanup_sta_ap_resources(
    mode: DesiredTransportMode,
    supplicant: Option<lmesh_wpa::WpaSupplicant>,
    open_ap_vif: Option<String>,
) {
    if let DesiredTransportMode::Sta {
        ap_mode: StaApMode::WpaP2p { ref go_iface, .. },
        ..
    } = mode
        && let Some(ref sup) = supplicant
        && let Err(error) = sup.p2p_group_remove(go_iface, Duration::from_secs(3))
    {
        tracing::warn!(
            error = %format!("{error:#}"),
            go_iface = %go_iface,
            "lmesh_p2p_group_remove_failed"
        );
    }
    if let Some(ap_iface) = open_ap_vif
        && let Ok(socket) = Nl80211Socket::open()
        && let Ok(idx) = ifindex(&ap_iface)
    {
        let _ = socket.stop_ap(idx);
        let _ = link_state_result(&ap_iface, false);
        if let Err(error) = socket.delete_interface(idx) {
            tracing::warn!(
                error = %format!("{error:#}"),
                ap_iface = %ap_iface,
                "lmesh_open_ap_vif_delete_failed"
            );
        }
    }
    drop(supplicant);
}

fn start_sta_open_ap_vif(
    sta_iface: &str,
    ap_iface: &str,
    ap_ssid: &str,
    channel: u8,
    freq: u32,
) -> anyhow::Result<()> {
    let socket = Nl80211Socket::open()?;
    let sta_idx = ifindex(sta_iface)?;
    if let Ok(existing_idx) = ifindex(ap_iface) {
        let _ = socket.stop_ap(existing_idx);
        let _ = link_state_result(ap_iface, false);
        let _ = socket.delete_interface(existing_idx);
    }
    let wiphy = socket.interface_wiphy(sta_idx)?;
    socket.new_interface(wiphy, ap_iface, NL80211_IFTYPE_AP)?;
    let cleanup_on_err = |err: anyhow::Error| -> anyhow::Error {
        if let Ok(idx) = ifindex(ap_iface) {
            let _ = socket.stop_ap(idx);
            let _ = link_state_result(ap_iface, false);
            let _ = socket.delete_interface(idx);
        }
        err
    };
    let ap_idx = ifindex(ap_iface).map_err(cleanup_on_err)?;
    let up = link_up_confirmed(ap_iface, 3);
    if up.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
        return Err(cleanup_on_err(anyhow::anyhow!(
            "failed to bring {ap_iface} up: {up}"
        )));
    }
    let mac = iface_mac(ap_iface).map_err(cleanup_on_err)?;
    if let Err((err, _)) = socket.start_open_ap(ap_idx, mac, ap_ssid, channel, freq, false, 100) {
        return Err(cleanup_on_err(err));
    }
    let _ = ensure_link_local_address(ap_iface);
    Ok(())
}

fn start_sta_concurrent_ap(
    iface: &str,
    associated_channel: u8,
    request: &TransportSetRequest,
    supplicant: Option<&lmesh_wpa::WpaSupplicant>,
) -> (StaApMode, Option<String>) {
    if request.ap == Some(0) || associated_channel == 0 {
        return (StaApMode::None, None);
    }
    let ap_ssid = request
        .ap_ssid
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_SSID)
        .to_owned();
    let ap_passphrase = request
        .ap_passphrase
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_AP_PASSPHRASE);
    let freq = channel_to_freq(associated_channel);
    let wants_open_ap = request.open == Some(true) && request.ap_passphrase.is_none();
    if wants_open_ap {
        let ap_iface = open_ap_iface_name(iface);
        match start_sta_open_ap_vif(iface, &ap_iface, &ap_ssid, associated_channel, freq) {
            Ok(()) => {
                tracing::info!(
                    ap_iface = %ap_iface,
                    ssid = %ap_ssid,
                    channel = associated_channel,
                    "lmesh_sta_concurrent_open_ap_started"
                );
                return (
                    StaApMode::OpenAp {
                        ap_iface: ap_iface.clone(),
                        ssid: ap_ssid,
                    },
                    Some(ap_iface),
                );
            }
            Err(error) => {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    ap_iface = %ap_iface,
                    channel = associated_channel,
                    "lmesh_sta_concurrent_open_ap_unavailable"
                );
                return (StaApMode::None, None);
            }
        }
    }
    let Some(sup) = supplicant else {
        return (StaApMode::None, None);
    };
    match sup.p2p_start_fixed_go(
        ap_ssid.as_bytes(),
        ap_passphrase,
        freq,
        Duration::from_secs(10),
    ) {
        Ok(group) => {
            let _ = link_up_confirmed(&group.iface, 3);
            let _ = ensure_link_local_address(&group.iface);
            tracing::info!(
                go_iface = %group.iface,
                ssid = %ap_ssid,
                channel = associated_channel,
                "lmesh_sta_concurrent_p2p_go_started"
            );
            (
                StaApMode::WpaP2p {
                    go_iface: group.iface,
                    ssid: ap_ssid,
                    passphrase: ap_passphrase.to_owned(),
                },
                None,
            )
        }
        Err(error) => {
            tracing::warn!(
                error = %format!("{error:#}"),
                channel = associated_channel,
                "lmesh_sta_concurrent_p2p_go_unavailable"
            );
            (StaApMode::None, None)
        }
    }
}

fn ipv6_rs_retry_interval(attempts: u32) -> Duration {
    Duration::from_secs(
        IPV6_RS_MIN_RETRY_SECS
            .saturating_mul(1u64 << attempts.min(4))
            .min(IPV6_RS_MAX_RETRY_SECS),
    )
}

fn solicit_ipv6_router_best_effort(iface: &str, runtime: &RuntimeContext, reason: &'static str) {
    match send_ipv6_router_solicitation(iface) {
        Ok(()) => tracing::debug!(iface = %iface, reason, "lmesh_ipv6_rs_sent"),
        Err(error) => tracing::debug!(iface = %iface, reason, %error, "lmesh_ipv6_rs_failed"),
    }
    runtime.lock_state().last_rs_sent = Some(Instant::now());
}

fn spawn_delayed_ipv6_rs(iface: String) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    handle.spawn(async move {
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        if !(has_ipv6_default_route(&iface) && has_ready_global_ipv6(&iface)) {
            match send_ipv6_router_solicitation(&iface) {
                Ok(()) => tracing::debug!(iface = %iface, reason = "delayed_post_assoc", "lmesh_ipv6_rs_sent"),
                Err(error) => tracing::debug!(iface = %iface, reason = "delayed_post_assoc", %error, "lmesh_ipv6_rs_failed"),
            }
        }
    });
}

fn maintain_sta_ipv6(iface: &str, runtime: &RuntimeContext, bssid_changed: bool) {
    let has_ipv6 = has_ipv6_default_route(iface) && has_ready_global_ipv6(iface);
    if bssid_changed {
        runtime.lock_state().rs_missing_attempts = 0;
        solicit_ipv6_router_best_effort(iface, runtime, "bssid_changed");
        spawn_delayed_ipv6_rs(iface.to_owned());
        return;
    }
    if has_ipv6 {
        let needs_keepalive = {
            let mut state = runtime.lock_state();
            state.had_global_ipv6 = true;
            state.rs_missing_attempts = 0;
            state
                .last_rs_sent
                .is_none_or(|at| at.elapsed() >= IPV6_RS_KEEPALIVE_INTERVAL)
        };
        if needs_keepalive {
            solicit_ipv6_router_best_effort(iface, runtime, "ipv6_keepalive");
        }
        return;
    }
    let send_reason = {
        let mut state = runtime.lock_state();
        if state.had_global_ipv6 {
            state.had_global_ipv6 = false;
            state.rs_missing_attempts = 0;
            Some("ipv6_lost")
        } else if state
            .last_rs_sent
            .is_none_or(|at| at.elapsed() >= ipv6_rs_retry_interval(state.rs_missing_attempts))
        {
            state.rs_missing_attempts = state.rs_missing_attempts.saturating_add(1);
            Some("ipv6_missing")
        } else {
            None
        }
    };
    if let Some(reason) = send_reason {
        solicit_ipv6_router_best_effort(iface, runtime, reason);
    }
}

fn should_recover_from_unmanaged_mode(
    manual: bool,
    mode: &DesiredTransportMode,
    iface_present: bool,
) -> bool {
    !manual && iface_present && matches!(mode, DesiredTransportMode::Off | DesiredTransportMode::Waiting)
}

fn teardown_sta_child_vifs_for_roam(
    radio: &Radio,
    runtime: &RuntimeContext,
    sup: &lmesh_wpa::WpaSupplicant,
) {
    let (nan, ap, open_ap_vif) = {
        let state = runtime.lock_state();
        let DesiredTransportMode::Sta {
            nan_coexist,
            ap_mode,
            ..
        } = &state.mode
        else {
            return;
        };
        (*nan_coexist, ap_mode.clone(), state.open_ap_vif.clone())
    };
    if nan && let Err(error) = radio.stop_monitor_only() {
        tracing::warn!(%error, "lmesh_monitor_stop_failed");
    }
    match ap {
        StaApMode::None => {}
        StaApMode::WpaP2p { go_iface, .. } => {
            if !go_iface.is_empty()
                && let Err(error) = sup.p2p_group_remove(&go_iface, Duration::from_secs(3))
            {
                tracing::warn!(%error, "lmesh_p2p_group_remove_failed");
            }
        }
        StaApMode::OpenAp { ap_iface, .. } => {
            if let Ok(socket) = Nl80211Socket::open()
                && let Ok(idx) = ifindex(&ap_iface)
            {
                let _ = socket.stop_ap(idx);
                let _ = link_state_result(&ap_iface, false);
                if let Err(error) = socket.delete_interface(idx) {
                    tracing::warn!(
                        error = %format!("{error:#}"),
                        ap_iface = %ap_iface,
                        "lmesh_open_ap_vif_delete_failed"
                    );
                }
            }
        }
    }
    if let Some(ap_iface) = open_ap_vif
        && let Ok(socket) = Nl80211Socket::open()
        && let Ok(idx) = ifindex(&ap_iface)
    {
        let _ = socket.stop_ap(idx);
        let _ = link_state_result(&ap_iface, false);
        let _ = socket.delete_interface(idx);
    }
    let mut state = runtime.lock_state();
    if let DesiredTransportMode::Sta {
        channel,
        ap_mode: current,
        ..
    } = &mut state.mode
    {
        *channel = 0;
        if let StaApMode::WpaP2p { go_iface, .. } = current {
            go_iface.clear();
        }
        state.open_ap_vif = None;
    }
}

// The station is already on the new channel. Rebuild only its child VIFs:
// stop_and_release() would bring the associated station itself down.
fn follow_sta_channel(radio: &Radio, runtime: &RuntimeContext, channel: u8) {
    let (iface, nan, ap) = {
        let state = runtime.lock_state();
        let DesiredTransportMode::Sta {
            channel: old,
            nan_coexist,
            ap_mode,
            ..
        } = &state.mode
        else {
            return;
        };
        if channel == 0 || channel == *old {
            return;
        }
        (state.iface.clone(), *nan_coexist, ap_mode.clone())
    };
    if nan && let Err(error) = radio.stop_monitor_only() {
        tracing::warn!(%error, "lmesh_monitor_stop_failed");
    }
    let mut request = TransportSetRequest::default();
    let (ap_mode, vif) = {
        let sup = runtime.lock_supplicant();
        match ap {
            StaApMode::None => request.ap = Some(0),
            StaApMode::OpenAp { ssid, .. } => {
                request.open = Some(true);
                request.ap_ssid = Some(ssid);
            }
            StaApMode::WpaP2p {
                go_iface,
                ssid,
                passphrase,
            } => {
                if !go_iface.is_empty()
                    && let Some(sup) = sup.as_ref()
                    && let Err(error) = sup.p2p_group_remove(&go_iface, Duration::from_secs(3))
                {
                    tracing::warn!(%error, "lmesh_p2p_group_remove_failed");
                }
                request.ap_ssid = Some(ssid);
                request.ap_passphrase = Some(passphrase);
            }
        }
        start_sta_concurrent_ap(&iface, channel, &request, sup.as_ref())
    };
    if nan && let Err(error) = radio.start_monitor_only(channel) {
        tracing::warn!(%error, "lmesh_monitor_restart_failed");
    }
    let mut state = runtime.lock_state();
    if let DesiredTransportMode::Sta {
        channel: old,
        ap_mode: current,
        ..
    } = &mut state.mode
    {
        *old = channel;
        *current = ap_mode;
        state.open_ap_vif = vif;
    }
}

fn wpa_runtime_dir() -> PathBuf {
    if let Some(path) = std::env::var_os("LMESH_WPA_RUNTIME_DIR") {
        return PathBuf::from(path);
    }
    if let Some(socket) = std::env::var_os("LMESH_CONTROL_SOCKET")
        && let Some(parent) = PathBuf::from(socket).parent()
    {
        return parent.join("wpa");
    }
    PathBuf::from("/run/mesh/lmesh/wpa")
}

/// Feeds what the radio observes into the discovery engine, which decodes, validates
/// and records it. The engine only exists once the service is running, so it is set
/// late.
#[derive(Default)]
pub struct EngineObserver {
    engine: OnceLock<Arc<Engine>>,
}

impl EngineObserver {
    fn observe(
        &self,
        bearer: &str,
        peer: [u8; 6],
        bssid: Option<[u8; 6]>,
        kind: DiscoveryPacketKind,
        payload: &[u8],
    ) -> Received {
        let Some(engine) = self.engine.get() else {
            return Received::Ignored;
        };
        if payload.is_empty() {
            return Received::Ignored;
        }
        let peer_text = mac_text(&peer);
        let carrier = Carrier {
            bearer,
            peer: &peer_text,
            sender: None,
            rssi_dbm: None,
            bssid,
            channel: None,
            kind,
        };
        engine.on_datagram(&carrier, payload)
    }
}

fn mac_text(mac: &[u8; 6]) -> String {
    mac.iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

impl Observer for EngineObserver {
    fn nan(&self, peer: [u8; 6], bssid: Option<[u8; 6]>, payloads: &[&[u8]]) -> NanAnnounce {
        let mut seen = NanAnnounce::default();
        if payloads.is_empty() {
            return seen;
        }
        for payload in payloads {
            match self.observe(
                "nan",
                peer,
                bssid,
                DiscoveryPacketKind::ActivePublish,
                payload,
            ) {
                Received::Announce { key, .. } => {
                    seen.summary = Some(json!({"device_id": key}));
                }
                Received::Rejected => seen.invalid_identity = true,
                _ => {}
            }
        }
        seen
    }

    fn nan_packet(
        &self,
        peer: [u8; 6],
        bssid: Option<[u8; 6]>,
        kind: NanPacketKind,
        payload: &[u8],
    ) {
        let kind = match kind {
            NanPacketKind::ActiveSubscribe => DiscoveryPacketKind::ActiveSubscribe,
            NanPacketKind::Followup => DiscoveryPacketKind::Followup,
        };
        self.observe("nan", peer, bssid, kind, payload);
    }

    fn now(
        &self,
        peer: [u8; 6],
        bssid: Option<[u8; 6]>,
        _kind: NowKind,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        // NOW discovery is NAN's discovery in NOW's envelope: the same bytes, the same
        // engine, and a request is answered on the medium it came on. Anything that is
        // not an announce or a request is ignored.
        match self.observe(
            "now",
            peer,
            bssid,
            DiscoveryPacketKind::ActivePublish,
            payload,
        ) {
            Received::Request { reply, .. } => Some(reply),
            _ => None,
        }
    }
}

/// The interface lmesh runs the radio on: `LMESH_INTERFACES`, else the `iface` field
/// in `net.toml` / `infra-sta.toml`, else the first `wlanN`.
/// Explicit `LMESH_INTERFACES=none` or `off` disables radio startup.
pub fn interface() -> (String, bool) {
    if let Some(raw) = std::env::var_os("LMESH_INTERFACES") {
        let trimmed = raw.to_string_lossy().trim().to_owned();
        if trimmed.eq_ignore_ascii_case("none") || trimmed.eq_ignore_ascii_case("off") {
            return ("wlan0".to_owned(), false);
        }
        if !trimmed.is_empty()
            && let Some(first) = lmesh_wifi::InterfaceSet::from_environment().names().first()
        {
            return (first.clone(), true);
        }
    }
    let config = load_network_config(None).ok().flatten();
    if let Some(creds) = &config
        && let Some(iface) = creds.policy().iface.as_deref().filter(|s| !s.is_empty())
    {
        return (iface.to_owned(), true);
    }
    // An explicitly empty allow-list requests detection. A bare invocation
    // without any Wi-Fi configuration must not claim a host's adapter.
    if config.is_none() && std::env::var_os("LMESH_INTERFACES").is_none() {
        return ("wlan0".to_owned(), false);
    }
    let iface = std::fs::read_dir("/sys/class/net")
        .ok()
        .and_then(|entries| {
            let names = entries
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok());
            detect_wlan(names)
        })
        .unwrap_or_else(|| "wlan0".to_owned());
    (iface, true)
}

fn detect_wlan(names: impl Iterator<Item = String>) -> Option<String> {
    names
        .filter_map(|name| {
            let index = name.strip_prefix("wlan")?.parse::<u32>().ok()?;
            Some((index, name))
        })
        .min()
        .map(|(_, name)| name)
}

/// The raw bearer: the QUIC bearer to attach to the node, the handle, and the
/// observer to give the engine to later.
pub fn create<P>() -> (
    dmesh_rawnan::linux::espnow_bearer::EspNowBearer<P>,
    Radio,
    Arc<EngineObserver>,
    bool,
)
where
    P: frpc::pool::PacketPool + Clone + Send + Sync + 'static,
    P::Packet: Send,
{
    let (iface, configured) = interface();
    let observer = Arc::new(EngineObserver::default());
    let (bearer, radio) = Radio::new::<P>(RadioConfig::for_interface(&iface), observer.clone());
    (bearer, radio, observer, configured)
}

/// Start the radio when a WLAN is configured, keep it in its target state, and
/// register the radio and `net.*` management methods.
pub fn register(
    registry: &Registry,
    radio: Radio,
    observer: &EngineObserver,
    discovery: &Arc<LocalDiscovery>,
    configured: bool,
) {
    let _ = observer.engine.set(discovery.engine().clone());
    let iface = radio.config().iface.clone();
    let runtime = Arc::new(RuntimeContext::new(
        iface.clone(),
        false,
        discovery.engine().device_id(),
    ));
    if configured {
        maintain(radio.clone(), discovery.clone(), runtime.clone());
    }
    persist_nodes(discovery.clone());
    register_methods(registry, radio, discovery.clone(), iface, runtime);
}

/// Keep the stable part of the inventory on disk: every minute, the authenticated devices are
/// merged into the node directory (identity, name, domain, type, a stable ESP MAC). The inventory
/// itself, live endpoints and sleep state stay in RAM and are rebuilt by discovery after a restart.
fn persist_nodes(discovery: Arc<LocalDiscovery>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let devices = discovery.engine().devices();
            let store = crate::companion::device_store();
            match tokio::task::spawn_blocking(move || {
                dmesh_discovery::persist::persist_devices(&store, &devices)
            })
            .await
            {
                Ok(Ok(0)) | Err(_) => {}
                Ok(Ok(written)) => tracing::info!(written, "lmesh_node_records_updated"),
                Ok(Err(error)) => tracing::warn!(%error, "lmesh_node_records_failed"),
            }
        }
    });
}

fn connect_sta_profile(
    radio: &Radio,
    runtime: &RuntimeContext,
    discovery: &Arc<LocalDiscovery>,
    iface: &str,
    profile: Option<&InfrastructureProfile>,
    ssid: &str,
    wpa_profile: lmesh_wpa::WpaNetworkProfile,
    policy: &NetworkPolicy,
    request: &TransportSetRequest,
    fallback_active: bool,
) -> Result<(), String> {
    let pinned_bssid = wpa_profile.bssid;
    let (prev_mode, prev_sup, prev_vif) = take_runtime_for_transition(runtime);
    cleanup_sta_ap_resources(prev_mode, prev_sup, prev_vif);
    radio
        .stop_and_release()
        .map_err(|error| format!("{error:#}"))?;

    let device_id = runtime.lock_state().device_id;
    let hostname = system_hostname();
    let baseline =
        apply_interface_baseline(iface, policy, &device_id, hostname.as_deref(), discovery);
    if let Some(ll) = baseline.link_local_v6 {
        runtime.lock_state().stable_link_local_v6 = Some(ll.to_string());
    }

    let supplicant =
        lmesh_wpa::WpaSupplicant::start(iface, wpa_runtime_dir(), Duration::from_secs(5))
            .map_err(|error| format!("wpa_supplicant start failed: {error:#}"))?;
    let network_id = supplicant
        .connect_profile(&wpa_profile, Duration::from_secs(20))
        .map_err(|error| format!("WPA STA connect to {ssid:?} failed: {error:#}"))?;
    let status = supplicant.status(Duration::from_secs(2)).ok();
    let freq = status
        .as_ref()
        .and_then(|s| s.freq_mhz)
        .or_else(|| supplicant.connected_frequency(Duration::from_secs(2)).ok())
        .ok_or_else(|| "query connected frequency failed".to_owned())?;
    let ch = freq_to_channel(freq).unwrap_or(request.channel.unwrap_or(0));
    let connected_bssid = status.as_ref().and_then(|s| s.bssid);

    let (ap_mode, open_ap_vif) = start_sta_concurrent_ap(iface, ch, request, Some(&supplicant));
    let nan_coexist = ch > 0 && request.now != Some(2);
    if nan_coexist && let Err(error) = radio.start_monitor_only(ch) {
        tracing::warn!(
            error = %format!("{error:#}"),
            channel = ch,
            "lmesh_sta_monitor_unavailable"
        );
    }

    let _ = set_interface_power_save(iface, policy.power_save);
    match apply_ip_configuration(
        iface,
        profile,
        policy,
        hostname.as_deref(),
        &device_id,
        discovery,
        IpOverrides::default(),
    ) {
        Ok(applied) => record_ip_result(runtime, &applied),
        Err(error) => {
            tracing::warn!(iface = %iface, %error, "lmesh_sta_ip_configuration_partial");
        }
    }
    solicit_ipv6_router_best_effort(iface, runtime, "sta_connect");
    spawn_delayed_ipv6_rs(iface.to_owned());

    *runtime.lock_supplicant() = Some(supplicant);
    let mut guard = runtime.lock_state();
    guard.iface = iface.to_owned();
    guard.mode = DesiredTransportMode::Sta {
        ssid: ssid.to_owned(),
        channel: ch,
        nan_coexist,
        ap_mode,
    };
    guard.open_ap_vif = open_ap_vif;
    guard.sta_network_id = Some(network_id);
    guard.current_bssid = connected_bssid;
    guard.pinned_bssid = pinned_bssid;
    guard.fallback_active = fallback_active;
    guard.last_roam_check = Some(Instant::now());
    Ok(())
}

fn enter_nan_ap_mode(
    radio: &Radio,
    runtime: &RuntimeContext,
    discovery: &Arc<LocalDiscovery>,
    iface: &str,
    policy: &NetworkPolicy,
    prefer_wpa2: bool,
    fallback_active: bool,
    ap_ssid: Option<&str>,
    ap_passphrase: Option<&str>,
) -> Result<(), String> {
    let device_id = runtime.lock_state().device_id;
    let hostname = system_hostname();

    if prefer_wpa2 {
        let passphrase = ap_passphrase.unwrap_or(DEFAULT_AP_PASSPHRASE);
        let ssid = ap_ssid
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_SSID)
            .to_owned();
        let (prev_mode, prev_sup, prev_vif) = take_runtime_for_transition(runtime);
        cleanup_sta_ap_resources(prev_mode, prev_sup, prev_vif);
        radio
            .stop_and_release()
            .map_err(|error| format!("{error:#}"))?;
        let baseline =
            apply_interface_baseline(iface, policy, &device_id, hostname.as_deref(), discovery);
        let sup_res =
            lmesh_wpa::WpaSupplicant::start(iface, wpa_runtime_dir(), Duration::from_secs(5))
                .map_err(|error| format!("wpa_supplicant start failed: {error:#}"))
                .and_then(|supplicant| {
                    supplicant
                        .start_wpa2_ap(
                            ssid.as_bytes(),
                            passphrase,
                            channel_to_freq(SHARED_CHANNEL),
                            Duration::from_secs(15),
                        )
                        .map(|()| supplicant)
                        .map_err(|error| format!("WPA2 AP start failed: {error:#}"))
                });
        match sup_res {
            Ok(supplicant) => {
                radio
                    .start_monitor_only(SHARED_CHANNEL)
                    .map_err(|error| format!("monitor start failed: {error:#}"))?;
                let _ = set_interface_power_save(iface, policy.power_save);
                if let Ok(applied) = apply_ip_configuration(
                    iface,
                    None,
                    policy,
                    hostname.as_deref(),
                    &device_id,
                    discovery,
                    IpOverrides {
                        dhcp: Some(false),
                        ..Default::default()
                    },
                ) {
                    record_ip_result(runtime, &applied);
                } else if let Some(ll) = baseline.link_local_v6 {
                    runtime.lock_state().stable_link_local_v6 = Some(ll.to_string());
                }
                *runtime.lock_supplicant() = Some(supplicant);
                let mut guard = runtime.lock_state();
                guard.iface = iface.to_owned();
                guard.mode = DesiredTransportMode::NanWpa2Ap {
                    ssid,
                    passphrase: passphrase.to_owned(),
                };
                guard.open_ap_vif = None;
                guard.fallback_active = fallback_active;
                if fallback_active {
                    guard.last_sta_retry = Some(Instant::now());
                }
                return Ok(());
            }
            Err(error) if fallback_active => {
                tracing::warn!(%error, "lmesh_fallback_wpa2_ap_unavailable_falling_back_to_open");
            }
            Err(error) => return Err(error),
        }
    }

    let needs_release = {
        let guard = runtime.lock_state();
        !matches!(guard.mode, DesiredTransportMode::NanOpenAp)
    };
    if needs_release {
        let (prev_mode, prev_sup, prev_vif) = take_runtime_for_transition(runtime);
        cleanup_sta_ap_resources(prev_mode, prev_sup, prev_vif);
        let _ = radio.stop_and_release();
    }
    radio.start().map_err(|error| format!("{error:#}"))?;
    let baseline =
        apply_interface_baseline(iface, policy, &device_id, hostname.as_deref(), discovery);
    if let Ok(applied) = apply_ip_configuration(
        iface,
        None,
        policy,
        hostname.as_deref(),
        &device_id,
        discovery,
        IpOverrides {
            dhcp: Some(false),
            ..Default::default()
        },
    ) {
        record_ip_result(runtime, &applied);
    } else if let Some(ll) = baseline.link_local_v6 {
        runtime.lock_state().stable_link_local_v6 = Some(ll.to_string());
    }
    let mut guard = runtime.lock_state();
    guard.iface = iface.to_owned();
    guard.mode = DesiredTransportMode::NanOpenAp;
    guard.open_ap_vif = None;
    guard.fallback_active = fallback_active;
    if fallback_active {
        guard.last_sta_retry = Some(Instant::now());
    }
    Ok(())
}

fn should_prefer_wpa2_fallback(policy: &NetworkPolicy, fallback_active: bool) -> bool {
    if let Ok(val) = std::env::var("LMESH_AP_BACKEND") {
        let val = val.trim();
        if val.eq_ignore_ascii_case("wpa2-ap") {
            return true;
        }
        if val.eq_ignore_ascii_case("open") {
            return false;
        }
    }
    if let Some(ref val) = policy.fallback_ap_backend {
        if val.eq_ignore_ascii_case("wpa2-ap") {
            return true;
        }
        if val.eq_ignore_ascii_case("open") {
            return false;
        }
    }
    fallback_active
}

fn reconcile_status(state: &TransportRuntime) -> NetReconcileResponse {
    let (ssid, channel) = match &state.mode {
        DesiredTransportMode::Sta { ssid, channel, .. } => (Some(ssid.clone()), Some(*channel)),
        DesiredTransportMode::NanWpa2Ap { ssid, .. } => (Some(ssid.clone()), Some(SHARED_CHANNEL)),
        DesiredTransportMode::NanOpenAp => (Some(DEFAULT_SSID.to_owned()), Some(SHARED_CHANNEL)),
        _ => (None, None),
    };
    NetReconcileResponse {
        state: Some(mode_state_label(&state.mode, state.fallback_active).to_owned()),
        ssid,
        channel,
        bssid: state.current_bssid.map(format_mac),
        link_local_v6: state.stable_link_local_v6.clone(),
        ipv4: state.configured_ipv4.clone(),
        fallback_active: Some(state.fallback_active),
    }
}

fn sta_matches(
    status: &lmesh_wpa::WpaStaStatus,
    ssid: &str,
    preferred: Option<&str>,
    pin: Option<[u8; 6]>,
) -> bool {
    status.wpa_state == "COMPLETED"
        && status.ssid.as_deref() == Some(ssid)
        && preferred.is_none_or(|s| s.is_empty() || s == ssid)
        && pin.is_none_or(|mac| Some(mac) == status.bssid)
}

fn reconcile_network_locked(
    radio: &Radio,
    runtime: &RuntimeContext,
    discovery: &Arc<LocalDiscovery>,
    iface_override: Option<&str>,
    allow_fallback: bool,
    prefer_ssid: Option<&str>,
) -> Result<NetReconcileResponse, String> {
    let iface = runtime.owned_iface(iface_override)?;
    let active = {
        let state = runtime.lock_state();
        if state.explicit_override {
            return Ok(reconcile_status(&state));
        }
        match &state.mode {
            DesiredTransportMode::Sta { ssid, .. } => Some(ssid.clone()),
            _ => None,
        }
    };
    if ifindex(&iface).is_err() {
        let (mode, sup, vif) = take_runtime_for_transition(runtime);
        radio.stop();
        cleanup_sta_ap_resources(mode, sup, vif);
        discovery.set_fallback_link_local_v6(None);
        let mut guard = runtime.lock_state();
        guard.mode = DesiredTransportMode::Waiting;
        guard.fallback_active = false;
        drop(guard);
        tracing::info!(%iface, "lmesh_interface_absent_waiting");
        return Ok(NetReconcileResponse {
            state: Some("waiting".to_owned()),
            ..Default::default()
        });
    }
    let creds_opt = load_network_config(Some(&iface)).map_err(|e| format!("{e:#}"))?;
    let status = active.as_ref().and_then(|_| {
        runtime
            .lock_supplicant()
            .as_ref()?
            .status(Duration::from_secs(1))
            .ok()
    });
    if let (Some(ssid), Some(status)) = (active, status)
        && let Some(profile) = creds_opt.as_ref().and_then(|c| c.find_by_ssid(&ssid))
        && sta_matches(&status, &ssid, prefer_ssid, profile.bssid())
    {
        if let Some(channel) = status.freq_mhz.and_then(freq_to_channel) {
            follow_sta_channel(radio, runtime, channel);
        }
        let mut state = runtime.lock_state();
        state.current_bssid = status.bssid;
        return Ok(reconcile_status(&state));
    }
    let policy = runtime.policy(
        creds_opt
            .as_ref()
            .map(|c| c.policy().clone())
            .unwrap_or_default(),
    );
    let _ = link_up_confirmed(&iface, 3);

    let profiles = creds_opt.as_ref().map(|c| c.profiles()).unwrap_or(&[]);

    if !profiles.is_empty() {
        let visible_bss = scan_bss_nl80211(&iface, true, false)
            .map(|(list, _)| list)
            .unwrap_or_default();

        let mut candidates: Vec<(&InfrastructureProfile, Option<[u8; 6]>)> = Vec::new();
        if let Some((best, strongest_bss)) =
            select_best_configured_network(profiles, &visible_bss, prefer_ssid)
        {
            candidates.push((best, strongest_bss.map(|bss| bss.bssid)));
            if !visible_bss.is_empty() {
                for p in profiles {
                    if p.ssid() != best.ssid() && visible_bss.iter().any(|b| b.ssid == p.ssid()) {
                        candidates.push((p, None));
                    }
                }
            }
        }

        let mut last_err = None;
        for (profile, bssid_hint) in candidates {
            let secret = (!profile.password().is_empty())
                .then_some((profile.password(), profile.psk_is_raw_hex()));
            let attempts: Vec<(Option<[u8; 6]>, bool)> =
                if profile.bssid().is_none() && bssid_hint.is_some() {
                    vec![(bssid_hint, true), (None, false)]
                } else {
                    vec![(profile.bssid(), false)]
                };
            for (target_bssid, clear_after_connect) in attempts {
                match build_wpa_network_profile(
                    profile.ssid(),
                    profile.security(),
                    secret,
                    target_bssid,
                    profile.priority(),
                    profile.bgscan().map(str::to_owned),
                ) {
                    Ok(wpa_profile) => {
                        let req = TransportSetRequest {
                            mode: Some(MODE_STA),
                            ssid: Some(profile.ssid().to_owned()),
                            ap: Some(1),
                            ..Default::default()
                        };
                        match connect_sta_profile(
                            radio,
                            runtime,
                            discovery,
                            &iface,
                            Some(profile),
                            profile.ssid(),
                            wpa_profile,
                            &policy,
                            &req,
                            false,
                        ) {
                            Ok(()) => {
                                if clear_after_connect {
                                    let net_id = runtime.lock_state().sta_network_id;
                                    if let Some(id) = net_id
                                        && let Some(sup) = runtime.lock_supplicant().as_ref()
                                    {
                                        let _ = sup.clear_bssid_pin(id, Duration::from_secs(2));
                                    }
                                    runtime.lock_state().pinned_bssid = None;
                                }
                                return Ok(reconcile_status(&runtime.lock_state()));
                            }
                            Err(error) => {
                                tracing::warn!(
                                    ssid = %profile.ssid(),
                                    bssid = ?target_bssid.map(format_mac),
                                    %error,
                                    "lmesh_reconcile_sta_failed"
                                );
                                last_err = Some(error);
                            }
                        }
                    }
                    Err(error) => {
                        last_err = Some(error);
                        break;
                    }
                }
            }
        }

        if !allow_fallback {
            return Err(last_err.unwrap_or_else(|| {
                "none of the configured SSIDs are visible or reachable".to_owned()
            }));
        }

        tracing::info!(
            iface = %iface,
            reason = ?last_err,
            "lmesh_no_configured_ssid_visible_falling_back_to_quasy_open_ap"
        );
        let prefer_wpa2 = should_prefer_wpa2_fallback(&policy, true);
        enter_nan_ap_mode(
            radio,
            runtime,
            discovery,
            &iface,
            &policy,
            prefer_wpa2,
            true,
            None,
            None,
        )?;
        let guard = runtime.lock_state();
        return Ok(NetReconcileResponse {
            state: Some(mode_state_label(&guard.mode, guard.fallback_active).to_owned()),
            ssid: Some(DEFAULT_SSID.to_owned()),
            bssid: None,
            channel: Some(SHARED_CHANNEL),
            link_local_v6: guard.stable_link_local_v6.clone(),
            ipv4: guard.configured_ipv4.clone(),
            fallback_active: Some(true),
        });
    }

    let prefer_wpa2 = should_prefer_wpa2_fallback(&policy, false);
    enter_nan_ap_mode(
        radio,
        runtime,
        discovery,
        &iface,
        &policy,
        prefer_wpa2,
        false,
        None,
        None,
    )?;
    let guard = runtime.lock_state();
    Ok(NetReconcileResponse {
        state: Some(mode_state_label(&guard.mode, guard.fallback_active).to_owned()),
        ssid: Some(DEFAULT_SSID.to_owned()),
        bssid: None,
        channel: Some(SHARED_CHANNEL),
        link_local_v6: guard.stable_link_local_v6.clone(),
        ipv4: guard.configured_ipv4.clone(),
        fallback_active: Some(false),
    })
}

fn spawn_discovery_announce(discovery: &Arc<LocalDiscovery>) {
    let discovery = discovery.clone();
    tokio::spawn(async move {
        if let Err(error) = discovery.announce().await {
            tracing::debug!(%error, "lmesh_udp_announce_after_net_change_skipped");
        }
    });
}

fn apply_initial_transport_locked(
    radio: &Radio,
    runtime: &RuntimeContext,
    discovery: &Arc<LocalDiscovery>,
) {
    if runtime.lock_state().explicit_override {
        return;
    }
    if let Err(error) = reconcile_network_locked(radio, runtime, discovery, None, true, None) {
        tracing::warn!(%error, "lmesh_initial_reconcile_failed_defaulting_open_ap");
        let mut guard = runtime.lock_state();
        if !guard.explicit_override {
            guard.mode = DesiredTransportMode::NanOpenAp;
        }
    }
}

fn evaluate_or_apply_bssid_check(
    radio: &Radio,
    runtime: &RuntimeContext,
    discovery: &Arc<LocalDiscovery>,
    req: NetBssidCheckRequest,
) -> Result<NetBssidCheckResponse, String> {
    let (active_ssid, state_bssid, pinned_bssid, last_switch) = {
        let guard = runtime.lock_state();
        let active_ssid = match &guard.mode {
            DesiredTransportMode::Sta { ssid, .. } => Some(ssid.clone()),
            _ => None,
        };
        (
            active_ssid,
            guard.current_bssid,
            guard.pinned_bssid,
            guard.last_roam_switch,
        )
    };
    let iface = runtime.owned_iface(req.iface.as_deref())?;
    let creds_opt = load_network_config(Some(&iface)).ok().flatten();
    let policy = runtime.policy(
        creds_opt
            .as_ref()
            .map(|c| c.policy().clone())
            .unwrap_or_default(),
    );
    let target_ssid = req
        .ssid
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(active_ssid)
        .or_else(|| creds_opt.as_ref().map(|c| c.ssid().to_owned()))
        .ok_or_else(|| "no STA SSID active or configured for bssid_check".to_owned())?;

    let fresh = req.fresh.unwrap_or(true);
    let (mut candidates, _) = scan_bss_nl80211(&iface, fresh, false)?;
    if candidates.is_empty() {
        let wpa_path = wpa_runtime_dir().join(&iface);
        if wpa_path.exists()
            && let Ok(raw) =
                lmesh_wpa::WpaClient::new(wpa_path).command("SCAN_RESULTS", Duration::from_secs(1))
        {
            candidates = lmesh_wpa::parse_scan_results(&raw)
                .into_iter()
                .map(|e| ScanBssCandidate {
                    bssid: e.bssid,
                    ssid: e.ssid,
                    frequency_mhz: e.frequency_mhz,
                    channel: freq_to_channel(e.frequency_mhz).unwrap_or(0),
                    signal_dbm: e.signal_dbm,
                    seen_ms_ago: 0,
                })
                .collect();
        }
    }

    let (live_bssid, _live_freq, live_rssi, _state) = query_live_sta_telemetry(&iface);
    let current_bssid = live_bssid.or(state_bssid);
    let current_rssi = live_rssi.and_then(|v| i8::try_from(v.clamp(-128, 127)).ok());
    let mut roam_policy = RoamPolicy::from(&policy);
    if let Some(delta) = req.min_delta_dbm {
        roam_policy.hysteresis_dbm = delta;
    }

    let now = Instant::now();
    let eval = evaluate_bssid_roam(
        &target_ssid,
        current_bssid,
        current_rssi,
        &candidates,
        &roam_policy,
        last_switch,
        now,
        req.force.unwrap_or(false),
        pinned_bssid.is_some(),
    );

    let mut switched = false;
    let mut reason = eval.reason.clone();
    if req.apply == Some(true)
        && eval.should_switch
        && let Some(target_bssid) = eval.best_bssid
    {
        let switch_req = NetBssidSwitchRequest {
            iface: Some(iface.clone()),
            bssid: Some(format_mac(target_bssid)),
            ssid: Some(target_ssid.clone()),
            pin: Some(false),
            clear_pin: Some(false),
        };
        let switch_res =
            switch_to_bssid_locked(radio, runtime, discovery, &iface, switch_req, &policy)?;
        if switch_res.ok == Some(true) {
            switched = true;
            reason = "switched".to_owned();
        }
    }

    {
        let mut guard = runtime.lock_state();
        guard.last_roam_check = Some(now);
        guard.last_roam_reason = Some(reason.clone());
        if let Some(b) = current_bssid
            && !switched
        {
            guard.current_bssid = Some(b);
        }
    }

    let wire_candidates = eval
        .candidates
        .iter()
        .map(|c| BssidCandidate {
            bssid: Some(format_mac(c.bssid)),
            ssid: Some(c.ssid.clone()),
            freq_mhz: Some(c.frequency_mhz),
            channel: Some(c.channel),
            rssi_dbm: Some(c.signal_dbm),
            seen_ms_ago: Some(c.seen_ms_ago),
            current: Some(Some(c.bssid) == current_bssid),
        })
        .collect();

    Ok(NetBssidCheckResponse {
        ssid: Some(target_ssid),
        current_bssid: eval.current_bssid.map(format_mac),
        current_rssi_dbm: eval.current_rssi_dbm.map(i32::from),
        best_bssid: eval.best_bssid.map(format_mac),
        best_rssi_dbm: eval.best_rssi_dbm.map(i32::from),
        best_freq_mhz: eval.best_freq_mhz,
        candidate_count: Some(eval.candidates.len().min(u32::MAX as usize) as u32),
        should_switch: Some(eval.should_switch),
        switched: Some(switched),
        reason: Some(reason),
        candidates: Some(wire_candidates),
    })
}

fn switch_to_bssid_locked(
    radio: &Radio,
    runtime: &RuntimeContext,
    discovery: &Arc<LocalDiscovery>,
    iface: &str,
    req: NetBssidSwitchRequest,
    policy: &NetworkPolicy,
) -> Result<NetBssidSwitchResponse, String> {
    let pin = req.pin.unwrap_or(false);
    let clear_pin = req.clear_pin.unwrap_or(false);
    let (prev_bssid, net_id, active_ssid, old_channel) = {
        let guard = runtime.lock_state();
        let (ssid, ch) = match &guard.mode {
            DesiredTransportMode::Sta { ssid, channel, .. } => (Some(ssid.clone()), *channel),
            _ => (None, 0),
        };
        (guard.current_bssid, guard.sta_network_id, ssid, ch)
    };

    if req.bssid.as_deref().is_none_or(|s| s.trim().is_empty()) {
        if clear_pin {
            if let Some(sup) = runtime.lock_supplicant().as_ref()
                && let Some(id) = net_id
            {
                sup.clear_bssid_pin(id, Duration::from_secs(2))
                    .map_err(|e| e.to_string())?;
            }
            runtime.lock_state().pinned_bssid = None;
            let (live_bssid, freq, rssi, _) = query_live_sta_telemetry(iface);
            let ps = query_interface_power_save(iface).unwrap_or(policy.power_save);
            return Ok(NetBssidSwitchResponse {
                ok: Some(true),
                previous_bssid: prev_bssid.or(live_bssid).map(format_mac),
                bssid: live_bssid.or(prev_bssid).map(format_mac),
                freq_mhz: freq,
                channel: freq.and_then(freq_to_channel),
                rssi_dbm: rssi,
                power_save: Some(ps),
            });
        }
        return Err("bssid_switch requires bssid or clear_pin=true".to_owned());
    }

    let bssid_text = req.bssid.as_deref().unwrap_or_default();
    let target_bssid =
        parse_mac_addr(bssid_text).ok_or_else(|| format!("invalid bssid {bssid_text:?}"))?;
    let requested_ssid = req
        .ssid
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let same_active_ssid = requested_ssid
        .as_deref()
        .is_none_or(|req_s| active_ssid.as_deref() == Some(req_s));

    let target_channel = ifindex(iface)
        .ok()
        .and_then(|idx| Nl80211Socket::open().ok()?.scan_dump(idx).ok())
        .and_then(|list| {
            list.into_iter()
                .find(|bss| bss.bssid == target_bssid)
                .map(|bss| bss.channel)
        });

    let roamed_status = if same_active_ssid {
        let sup_guard = runtime.lock_supplicant();
        if let Some(sup) = sup_guard.as_ref() {
            if clear_pin
                && !pin
                && let Some(id) = net_id
            {
                sup.clear_bssid_pin(id, Duration::from_secs(2))
                    .map_err(|e| e.to_string())?;
                runtime.lock_state().pinned_bssid = None;
            }
            if target_channel.is_some_and(|ch| ch != 0 && ch != old_channel) {
                teardown_sta_child_vifs_for_roam(radio, runtime, sup);
            }
            let previous = runtime.lock_state().pinned_bssid;
            match sup.roam_with_previous_pin(
                target_bssid,
                net_id,
                pin,
                previous,
                Duration::from_secs(15),
            ) {
                Ok(status) => Some(status),
                Err(error) => {
                    tracing::warn!(
                        iface = %iface,
                        target = %format_mac(target_bssid),
                        %error,
                        "lmesh_in_place_roam_failed_falling_back_to_reconnect"
                    );
                    None
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    if let Some(status) = roamed_status {
        let ps = set_interface_power_save(iface, policy.power_save).unwrap_or(policy.power_save);
        let (_, live_freq, live_rssi, _) = query_live_sta_telemetry(iface);
        let freq = status.freq_mhz.or(live_freq);
        let ch = freq.and_then(freq_to_channel);

        if let Some(new_ch) = ch {
            follow_sta_channel(radio, runtime, new_ch);
        }

        {
            let mut guard = runtime.lock_state();
            guard.current_bssid = status.bssid.or(Some(target_bssid));
            guard.rs_missing_attempts = 0;
            if pin {
                guard.pinned_bssid = Some(target_bssid);
            } else if clear_pin {
                guard.pinned_bssid = None;
            }
            guard.last_roam_switch = Some(Instant::now());
            guard.last_roam_reason = Some(if pin {
                "pinned_manual_switch".to_owned()
            } else {
                "manual_switch".to_owned()
            });
        }
        solicit_ipv6_router_best_effort(iface, runtime, "bssid_roam");
        spawn_delayed_ipv6_rs(iface.to_owned());

        return Ok(NetBssidSwitchResponse {
            ok: Some(true),
            previous_bssid: prev_bssid.map(format_mac),
            bssid: status.bssid.or(Some(target_bssid)).map(format_mac),
            freq_mhz: freq,
            channel: ch,
            rssi_dbm: live_rssi,
            power_save: Some(ps),
        });
    }

    let creds_opt = load_network_config(Some(iface))
        .map_err(|error| format!("load network config: {error:#}"))?;
    let creds = creds_opt
        .as_ref()
        .ok_or_else(|| "no configured STA profile available for bssid_switch".to_owned())?;
    let target_ssid = requested_ssid
        .or(active_ssid)
        .unwrap_or_else(|| creds.ssid().to_owned());
    let profile = creds
        .find_by_ssid(&target_ssid)
        .ok_or_else(|| format!("no STA profile found for SSID {target_ssid:?}"))?;
    let secret =
        (!profile.password().is_empty()).then_some((profile.password(), profile.psk_is_raw_hex()));
    let wpa_profile = build_wpa_network_profile(
        profile.ssid(),
        profile.security(),
        secret,
        Some(target_bssid),
        profile.priority(),
        profile.bgscan().map(str::to_owned),
    )?;
    let connect_req = TransportSetRequest {
        mode: Some(MODE_STA),
        ssid: Some(profile.ssid().to_owned()),
        ap: Some(1),
        ..Default::default()
    };
    connect_sta_profile(
        radio,
        runtime,
        discovery,
        iface,
        Some(profile),
        profile.ssid(),
        wpa_profile,
        policy,
        &connect_req,
        false,
    )?;
    if !pin {
        let new_net_id = runtime.lock_state().sta_network_id;
        if let Some(id) = new_net_id
            && let Some(sup) = runtime.lock_supplicant().as_ref()
        {
            let _ = sup.clear_bssid_pin(id, Duration::from_secs(2));
        }
    }
    let (live_bssid, live_freq, live_rssi, _) = query_live_sta_telemetry(iface);
    let ps = set_interface_power_save(iface, policy.power_save).unwrap_or(policy.power_save);
    let mut guard = runtime.lock_state();
    guard.pinned_bssid = pin.then_some(target_bssid);
    guard.last_roam_switch = Some(Instant::now());
    guard.last_roam_reason = Some(if pin {
        "pinned_manual_switch".to_owned()
    } else {
        "manual_switch".to_owned()
    });
    let active_bssid = live_bssid.or(guard.current_bssid).or(Some(target_bssid));
    guard.current_bssid = active_bssid;
    let ch = live_freq.and_then(freq_to_channel).or(match guard.mode {
        DesiredTransportMode::Sta { channel, .. } if channel > 0 => Some(channel),
        _ => None,
    });
    Ok(NetBssidSwitchResponse {
        ok: Some(true),
        previous_bssid: prev_bssid.map(format_mac),
        bssid: active_bssid.map(format_mac),
        freq_mhz: live_freq,
        channel: ch,
        rssi_dbm: live_rssi,
        power_save: Some(ps),
    })
}

// One blocking operation per tick, serialized with the control RPCs. Never
// hold the state mutex over supplicant, scan, or network configuration calls.
fn maintain_network_locked(
    radio: &Radio,
    runtime: &RuntimeContext,
    discovery: &Arc<LocalDiscovery>,
) -> Result<bool, String> {
    let (iface, mode, sta, fallback, manual, pinned, last_roam, last_retry) = {
        let s = runtime.lock_state();
        (
            s.iface.clone(),
            s.mode.clone(),
            matches!(s.mode, DesiredTransportMode::Sta { .. }),
            s.fallback_active,
            s.explicit_override,
            s.pinned_bssid.is_some(),
            s.last_roam_check,
            s.last_sta_retry,
        )
    };
    if should_recover_from_unmanaged_mode(manual, &mode, ifindex(&iface).is_ok()) {
        tracing::warn!(%iface, "lmesh_recovering_from_unmanaged_off_or_waiting");
        reconcile_network_locked(radio, runtime, discovery, None, true, None)?;
        return Ok(true);
    }
    if sta {
        let live = runtime
            .lock_supplicant()
            .as_ref()
            .and_then(|sup| sup.status(Duration::from_secs(1)).ok());
        match live {
            Some(status) if status.wpa_state == "COMPLETED" => {
                let bssid_changed = {
                    let mut state = runtime.lock_state();
                    state.sta_unhealthy_since = None;
                    let prev_bssid = state.current_bssid;
                    state.current_bssid = status.bssid;
                    status.bssid.is_some()
                        && prev_bssid.is_some()
                        && status.bssid != prev_bssid
                };
                if let Some(channel) = status.freq_mhz.and_then(freq_to_channel) {
                    follow_sta_channel(radio, runtime, channel);
                }
                maintain_sta_ipv6(&iface, runtime, bssid_changed);
            }
            Some(status) if !matches!(status.wpa_state.as_str(), "DISCONNECTED" | "INACTIVE") => {
                let since = {
                    let mut state = runtime.lock_state();
                    *state.sta_unhealthy_since.get_or_insert_with(Instant::now)
                };
                if !manual && since.elapsed() >= STA_STUCK_GRACE {
                    tracing::warn!(
                        %iface,
                        wpa_state = %status.wpa_state,
                        "lmesh_sta_stuck_reconciling"
                    );
                    runtime.lock_state().sta_unhealthy_since = None;
                    reconcile_network_locked(radio, runtime, discovery, None, true, None)?;
                    return Ok(true);
                }
                return Ok(false);
            }
            _ if manual => return Ok(false),
            _ => {
                runtime.lock_state().sta_unhealthy_since = None;
                reconcile_network_locked(radio, runtime, discovery, None, true, None)?;
                return Ok(true);
            }
        }
    }
    if manual || !(fallback || (sta && !pinned)) {
        return Ok(false);
    }
    let Some(creds) = load_network_config(Some(&iface)).map_err(|e| e.to_string())? else {
        return Ok(false);
    };
    let policy = creds.policy();
    let due = |last: Option<Instant>, seconds| {
        seconds > 0 && last.is_none_or(|at| at.elapsed() >= Duration::from_secs(seconds))
    };
    if sta {
        let (_, _, live_rssi, _) = query_live_sta_telemetry(&iface);
        let weak_or_unknown =
            live_rssi.is_none_or(|rssi| rssi <= i32::from(policy.roam_rssi_threshold_dbm));
        if weak_or_unknown {
            let interval =
                WEAK_SIGNAL_ROAM_CHECK_INTERVAL.min(Duration::from_secs(policy.roam_interval_secs));
            if policy.roam_interval_secs > 0
                && last_roam.is_none_or(|at| at.elapsed() >= interval)
            {
                evaluate_or_apply_bssid_check(
                    radio,
                    runtime,
                    discovery,
                    NetBssidCheckRequest {
                        fresh: Some(true),
                        apply: Some(true),
                        ..Default::default()
                    },
                )?;
            }
        } else if due(last_roam, policy.roam_interval_secs) {
            let mut guard = runtime.lock_state();
            guard.last_roam_check = Some(Instant::now());
            guard.last_roam_reason = Some("below_threshold".to_owned());
        }
    } else if fallback
        && !creds.profiles().is_empty()
        && due(last_retry, policy.sta_retry_interval_secs)
    {
        runtime.lock_state().last_sta_retry = Some(Instant::now());
        let (visible, _) = scan_bss_nl80211(&iface, true, false)?;
        if !visible.is_empty()
            && select_best_configured_network(creds.profiles(), &visible, None).is_some()
        {
            let result = reconcile_network_locked(radio, runtime, discovery, None, true, None)?;
            return Ok(result.fallback_active == Some(false));
        }
    }
    Ok(false)
}

/// Bring the interface to the chain's target state, and keep it there. Starting is
/// idempotent, so the periodic check changes nothing while the interface is right and
/// recovers when the adapter reappears. Also runs periodic BSSID signal monitoring/roaming
/// and STA recovery from DMesh quasi-open AP fallback.
fn maintain(radio: Radio, discovery: Arc<LocalDiscovery>, runtime: Arc<RuntimeContext>) {
    let started = std::time::Instant::now();
    let interval = Duration::from_millis(dmesh_rawnan::NAN_ACTIVE_PUBLISH_INTERVAL_MS);
    tokio::spawn(async move {
        let iface = runtime.lock_state().iface.clone();
        let iface_notify = Arc::new(tokio::sync::Notify::new());
        crate::net::spawn_link_watcher(iface.clone(), iface_notify.clone());

        // The kernel never assigns ifindex 0. Treat startup as a link change.
        let mut previous_index = Some(0);
        let mut last_publish: Option<std::time::Instant> = None;
        loop {
            let worker = radio.clone();
            let rt = runtime.clone();
            let disc = discovery.clone();
            let tick = tokio::task::spawn_blocking(move || {
                let _op = rt.lock_op();
                let index = ifindex(&worker.config().iface).ok();
                let changed = if previous_index != index {
                    let was_off = matches!(rt.lock_state().mode, DesiredTransportMode::Off);
                    if previous_index.is_some_and(|old| old != 0) {
                        let (mode, sup, vif) = take_runtime_for_transition(&rt);
                        worker.stop();
                        cleanup_sta_ap_resources(mode, sup, vif);
                        disc.set_fallback_link_local_v6(None);
                    }
                    if index.is_none() {
                        let mut state = rt.lock_state();
                        if !state.explicit_override || !was_off {
                            state.mode = DesiredTransportMode::Waiting;
                        }
                    } else {
                        apply_initial_transport_locked(&worker, &rt, &disc);
                    }
                    true
                } else {
                    maintain_network_locked(&worker, &rt, &disc).unwrap_or_else(|error| {
                        tracing::warn!(%error, "lmesh_network_maintenance_failed");
                        false
                    })
                };
                let mode = rt.lock_state().mode.clone();
                let result = match mode {
                    DesiredTransportMode::NanOpenAp => worker.start().map(|_| ()),
                    DesiredTransportMode::NanWpa2Ap { .. } => {
                        worker.start_monitor_only(SHARED_CHANNEL)
                    }
                    DesiredTransportMode::Sta {
                        channel,
                        nan_coexist: true,
                        ..
                    } => worker.start_monitor_only(channel),
                    _ => return (index, changed, false),
                };
                if let Err(error) = result {
                    tracing::warn!(%error, "lmesh_radio_maintenance_failed");
                    return (index, changed, false);
                }
                (index, changed, true)
            })
            .await;
            let started_ok = match tick {
                Ok((index, changed, ok)) => {
                    previous_index = index;
                    if changed {
                        let _ = discovery.announce().await;
                    }
                    ok
                }
                Err(error) => {
                    tracing::warn!(%error, "lmesh_radio_task_failed");
                    false
                }
            };
            if started_ok && last_publish.is_none_or(|at| at.elapsed() >= interval) {
                match discovery.nan_announce_service_info(started.elapsed().as_secs()) {
                    Ok(service_info) => match radio.set_publish(&service_info) {
                        Ok(()) => last_publish = Some(std::time::Instant::now()),
                        Err(error) => {
                            tracing::warn!(error = %format!("{error:#}"), "lmesh_nan_publish_failed");
                        }
                    },
                    Err(error) => {
                        tracing::warn!(error = %format!("{error:#}"), "lmesh_nan_announce_failed");
                    }
                }
            }
            tokio::select! {
                _ = iface_notify.notified() => {},
                _ = tokio::time::sleep(MAINTAIN_INTERVAL) => {},
            }
        }
    });
}

/// `telemetry.now`, `telemetry.nan`, `telemetry.udp6` and `telemetry.wifi_link`: the counters
/// Linux has a source for (API.md names them per method); the rest stay absent, never zero.
fn register_telemetry(registry: &Registry, radio: &Radio, iface: String) {
    let now = radio.clone();
    assert!(
        registry.register(
            methods::TELEMETRY_NOW_METRICS,
            TypedHandler::new(move |_: TelemetryNowRequest, _: CallContext| {
                let counters = now.counters();
                async move {
                    Ok::<_, String>(TelemetryNowResponse {
                        tx_attempted: Some(counters.now_tx_attempted),
                        tx_accepted: Some(counters.now_tx_accepted),
                        tx_failed: Some(counters.now_tx_failed),
                        rx_dispatched: Some(counters.now_quic),
                        rx_accepted: Some(counters.now_actions),
                        rx_self_echo: Some(counters.now_reflections),
                        ..Default::default()
                    })
                }
            }),
        ),
        "telemetry.now registered twice"
    );
    let nan = radio.clone();
    assert!(
        registry.register(
            methods::TELEMETRY_NAN_METRICS,
            TypedHandler::new(move |_: TelemetryNanRequest, _: CallContext| {
                let counters = nan.counters();
                async move {
                    Ok::<_, String>(TelemetryNanResponse {
                        beacons: Some(counters.nan_beacons),
                        sdfs: Some(counters.nan_service_frames),
                        ..Default::default()
                    })
                }
            }),
        ),
        "telemetry.nan registered twice"
    );
    assert!(
        registry.register(
            methods::TELEMETRY_UDP6_METRICS,
            TypedHandler::new(|_: TelemetryUdp6Request, _: CallContext| async {
                Ok::<_, String>(TelemetryUdp6Response {
                    rx_invalid: Some(lmesh_wifi::mesh_core::announce_parse_errors()),
                    ..Default::default()
                })
            }),
        ),
        "telemetry.udp6 registered twice"
    );
    assert!(
        registry.register(
            methods::TELEMETRY_WIFI_LINK_METRICS,
            TypedHandler::new(move |_: TelemetryWifiLinkRequest, _: CallContext| {
                let iface = iface.clone();
                async move {
                    let links =
                        tokio::task::spawn_blocking(move || lmesh_wifi::station_links(&iface))
                            .await
                            .map_err(|error| error.to_string())?
                            .map_err(|error| format!("{error:#}"))?;
                    Ok::<_, String>(TelemetryWifiLinkResponse {
                        links: Some(links),
                        ..Default::default()
                    })
                }
            }),
        ),
        "telemetry.wifi_link registered twice"
    );
}

fn register_methods(
    registry: &Registry,
    radio: Radio,
    discovery: Arc<LocalDiscovery>,
    iface: String,
    runtime: Arc<RuntimeContext>,
) {
    register_telemetry(registry, &radio, iface.clone());
    let status_radio = radio.clone();
    assert!(
        registry.register(
            methods::TELEMETRY_NAN_STATUS,
            TypedHandler::new(move |_: TelemetryNanStatusRequest, _: CallContext| {
                let status = status_radio.nan_status();
                async move {
                    Ok::<_, String>(TelemetryNanStatusResponse {
                        active: Some(status.active),
                        cluster_id: status.cluster_id.map(|mac| mac.to_vec()),
                        sync_id: status.sync_id.map(|mac| mac.to_vec()),
                        publishing: Some(status.publishing),
                        publish_pending: None,
                    })
                }
            }),
        ),
        "telemetry.nan_status registered twice"
    );

    let transport_radio = radio.clone();
    let transport_runtime = runtime.clone();
    let transport_discovery = discovery.clone();
    assert!(
        registry.register(
            methods::TRANSPORT_SET,
            Authorized(TypedHandler::new(
                move |request: TransportSetRequest, _: CallContext| {
                    let radio = transport_radio.clone();
                    let runtime = transport_runtime.clone();
                    let disc = transport_discovery.clone();
                    async move {
                        let disc_block = disc.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            let _op = runtime.lock_op();
                            let response =
                                apply_transport_set(&radio, &runtime, &disc_block, request)?;
                            runtime.lock_state().explicit_override = true;
                            Ok::<_, String>(response)
                        })
                        .await
                        .map_err(|error| error.to_string())??;
                        spawn_discovery_announce(&disc);
                        Ok::<_, String>(res)
                    }
                },
            )),
        ),
        "transport.set registered twice"
    );

    assert!(
        registry.register(
            methods::WIFI_SCAN,
            WifiScanHandler {
                iface,
                runtime: runtime.clone(),
            }
        ),
        "wifi.scan registered twice"
    );

    let active_radio = radio.clone();
    let active_discovery = discovery.clone();
    assert!(
        registry.register(
            methods::DISCOVERY_ACTIVE,
            TypedHandler::new(move |request: DiscoveryActiveRequest, _: CallContext| {
                let (radio, discovery) = (active_radio.clone(), active_discovery.clone());
                async move { discovery_active(&radio, &discovery, request).await }
            }),
        ),
        "discovery.active registered twice"
    );

    assert!(
        registry.register(
            methods::NAN_WAKEUP,
            WakeupHandler {
                radio: radio.clone(),
                pair: false
            }
        ),
        "nan.wakeup registered twice"
    );
    assert!(
        registry.register(
            methods::NAN_PAIR_WAKEUP,
            WakeupHandler {
                radio: radio.clone(),
                pair: true
            }
        ),
        "nan.pair_wakeup registered twice"
    );

    let net_status_rt = runtime.clone();
    assert!(
        registry.register(
            methods::NET_STATUS,
            Authorized(TypedHandler::new(
                move |request: NetStatusRequest, _: CallContext| {
                    let runtime = net_status_rt.clone();
                    async move {
                        tokio::task::spawn_blocking(move || execute_net_status(&runtime, request))
                            .await
                            .map_err(|error| error.to_string())?
                    }
                },
            )),
        ),
        "net.status registered twice"
    );

    let bssid_check_radio = radio.clone();
    let bssid_check_rt = runtime.clone();
    let bssid_check_disc = discovery.clone();
    assert!(
        registry.register(
            methods::NET_BSSID_CHECK,
            Authorized(TypedHandler::new(
                move |request: NetBssidCheckRequest, _: CallContext| {
                    let radio = bssid_check_radio.clone();
                    let runtime = bssid_check_rt.clone();
                    let disc = bssid_check_disc.clone();
                    async move {
                        let disc_block = disc.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            let _op = runtime.lock_op();
                            evaluate_or_apply_bssid_check(&radio, &runtime, &disc_block, request)
                        })
                        .await
                        .map_err(|error| error.to_string())??;
                        if res.switched == Some(true) {
                            spawn_discovery_announce(&disc);
                        }
                        Ok::<_, String>(res)
                    }
                },
            )),
        ),
        "net.bssid_check registered twice"
    );

    let bssid_switch_radio = radio.clone();
    let bssid_switch_rt = runtime.clone();
    let bssid_switch_disc = discovery.clone();
    assert!(
        registry.register(
            methods::NET_BSSID_SWITCH,
            Authorized(TypedHandler::new(
                move |request: NetBssidSwitchRequest, _: CallContext| {
                    let radio = bssid_switch_radio.clone();
                    let runtime = bssid_switch_rt.clone();
                    let disc = bssid_switch_disc.clone();
                    async move {
                        let disc_block = disc.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            let _op = runtime.lock_op();
                            execute_bssid_switch_locked(&radio, &runtime, &disc_block, request)
                        })
                        .await
                        .map_err(|error| error.to_string())??;
                        spawn_discovery_announce(&disc);
                        Ok::<_, String>(res)
                    }
                },
            )),
        ),
        "net.bssid_switch registered twice"
    );

    let reconcile_radio = radio;
    let reconcile_rt = runtime.clone();
    let reconcile_disc = discovery.clone();
    assert!(
        registry.register(
            methods::NET_RECONCILE,
            Authorized(TypedHandler::new(
                move |request: NetReconcileRequest, _: CallContext| {
                    let radio = reconcile_radio.clone();
                    let runtime = reconcile_rt.clone();
                    let disc = reconcile_disc.clone();
                    async move {
                        let disc_block = disc.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            let _op = runtime.lock_op();
                            runtime.owned_iface(request.iface.as_deref())?;
                            if request.clear_override == Some(true) {
                                runtime.lock_state().explicit_override = false;
                            }
                            reconcile_network_locked(
                                &radio,
                                &runtime,
                                &disc_block,
                                request.iface.as_deref(),
                                request.allow_fallback.unwrap_or(true),
                                request.prefer_ssid.as_deref(),
                            )
                        })
                        .await
                        .map_err(|error| error.to_string())??;
                        spawn_discovery_announce(&disc);
                        Ok::<_, String>(res)
                    }
                },
            )),
        ),
        "net.reconcile registered twice"
    );

    let ps_rt = runtime.clone();
    assert!(
        registry.register(
            methods::NET_POWER_SAVE,
            Authorized(TypedHandler::new(
                move |request: NetPowerSaveRequest, _: CallContext| {
                    let runtime = ps_rt.clone();
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let _op = runtime.lock_op();
                            let iface = runtime.owned_iface(request.iface.as_deref())?;
                            let desired = request.enabled.unwrap_or(false);
                            let actual = set_interface_power_save(&iface, desired)?;
                            runtime.lock_state().power_save = Some(desired);
                            Ok::<_, String>(NetPowerSaveResponse {
                                iface: Some(iface),
                                enabled: Some(actual),
                            })
                        })
                        .await
                        .map_err(|error| error.to_string())?
                    }
                },
            )),
        ),
        "net.power_save registered twice"
    );

    let ip_rt = runtime;
    let ip_disc = discovery;
    assert!(
        registry.register(
            methods::NET_CONFIGURE_IP,
            Authorized(TypedHandler::new(
                move |request: NetConfigureIpRequest, _: CallContext| {
                    let runtime = ip_rt.clone();
                    let disc = ip_disc.clone();
                    async move {
                        let disc_block = disc.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            let _op = runtime.lock_op();
                            runtime.owned_iface(request.iface.as_deref())?;
                            execute_configure_ip(&runtime, &disc_block, request)
                        })
                        .await
                        .map_err(|error| error.to_string())??;
                        spawn_discovery_announce(&disc);
                        Ok::<_, String>(res)
                    }
                },
            )),
        ),
        "net.configure_ip registered twice"
    );
}

/// How long a directed NOW request waits for its reply: a sleepy peer answers in a
/// DW0/DW8 window, up to a few seconds away.
const DIRECTED_WAIT: Duration = Duration::from_secs(8);

fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut parts = text.split(':');
    for byte in &mut mac {
        *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

/// `discovery.active`: discovery on every medium, with the same request on each. UDP
/// multicast is sent once; NOW and NAN are sent now and again in the next discovery
/// windows (sleepy peers only listen in DW0 and DW8). `to` selects one peer: a
/// `udp://` endpoint, or a NOW MAC (a directed request whose reply is awaited).
async fn discovery_active(
    radio: &Radio,
    discovery: &Arc<LocalDiscovery>,
    request: DiscoveryActiveRequest,
) -> Result<DiscoveryActiveResponse, String> {
    if let Some(destination) = request.to.as_deref() {
        if destination.starts_with("udp://") {
            discovery
                .directed_request(destination)
                .await
                .map_err(|error| format!("{error:#}"))?;
            return Ok(DiscoveryActiveResponse::default());
        }
        let Some(peer) = parse_mac(destination) else {
            return Err(format!(
                "discovery.active to={destination}: expected udp://HOST or a MAC address"
            ));
        };
        let id = now_ms();
        let mut record = [0u8; 96];
        let used = dmesh_discovery::announce::encode_discovery_request(id, &mut record)
            .ok_or("encode announce.discovery")?;
        let waiting = discovery.engine().expect_response(id);
        // Directed: NOW and NAN, now and in the next discovery windows.
        radio.request(record[..used].to_vec(), Some(peer), true);
        let outcome = tokio::task::spawn_blocking(move || waiting.recv_timeout(DIRECTED_WAIT))
            .await
            .map_err(|error| error.to_string())?;
        discovery.engine().forget_response(id);
        return outcome
            .map(|_| DiscoveryActiveResponse::default())
            .map_err(|_| format!("no discovery reply from {destination}"));
    }
    let medium = request.medium.as_deref();
    let wants = |names: &[&str]| medium.is_none_or(|medium| names.contains(&medium));
    let mut failures = Vec::new();
    if wants(&["all", "mcast", "udp", "udp6"]) {
        if let Err(error) = discovery.broadcast_request().await {
            failures.push(format!("udp: {error:#}"));
        }
    }
    if wants(&["all", "nan", "now", "best"]) {
        let id = now_ms();
        let mut record = [0u8; 96];
        match dmesh_discovery::announce::encode_discovery_request(id, &mut record) {
            Some(used) => {
                radio.request(
                    record[..used].to_vec(),
                    None,
                    wants(&["all", "nan", "best"]) && radio.nan_enabled(),
                );
            }
            None => failures.push("encode announce.discovery".to_owned()),
        }
    }
    if failures.is_empty() {
        Ok(DiscoveryActiveResponse::default())
    } else {
        Err(failures.join("; "))
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(1)
        .max(1)
}

fn execute_net_status(
    runtime: &RuntimeContext,
    req: NetStatusRequest,
) -> Result<NetStatusResponse, String> {
    let (
        mode,
        fallback_active,
        pinned_bssid,
        last_roam_reason,
        configured_ipv4,
        configured_gateway_v4,
        stable_link_local_v6,
        state_bssid,
    ) = {
        let guard = runtime.lock_state();
        (
            guard.mode.clone(),
            guard.fallback_active,
            guard.pinned_bssid,
            guard.last_roam_reason.clone(),
            guard.configured_ipv4.clone(),
            guard.configured_gateway_v4.clone(),
            guard.stable_link_local_v6.clone(),
            guard.current_bssid,
        )
    };
    let iface = runtime.owned_iface(req.iface.as_deref())?;
    let creds_opt = load_network_config(Some(&iface)).ok().flatten();
    let policy = creds_opt
        .as_ref()
        .map(|c| c.policy().clone())
        .unwrap_or_default();
    let (live_bssid, live_freq, live_rssi, _) = query_live_sta_telemetry(&iface);
    let power_save = query_interface_power_save(&iface);
    let link_local_v6 = stable_link_local_v6
        .filter(|s| {
            s.parse().is_ok_and(|addr| {
                dmesh_rawnan::linux::ready_specific_link_local_address(&iface, addr)
            })
        })
        .or_else(|| ready_link_local_address(&iface).map(|a| a.to_string()));
    let ipv4 = list_interface_ipv4_addresses(&iface)
        .into_iter()
        .next()
        .map(|(ip, prefix)| format!("{ip}/{prefix}"))
        .or(configured_ipv4);
    let hostname = system_hostname();
    let host_index = hostname.as_deref().and_then(host_index_from_hostname);

    let (ssid, mode_ch, ap_iface) = match &mode {
        DesiredTransportMode::Sta {
            ssid,
            channel,
            ap_mode,
            ..
        } => {
            let ap_if = match ap_mode {
                StaApMode::None => None,
                StaApMode::WpaP2p { go_iface, .. } => Some(go_iface.clone()),
                StaApMode::OpenAp { ap_iface, .. } => Some(ap_iface.clone()),
            };
            (Some(ssid.clone()), Some(*channel), ap_if)
        }
        DesiredTransportMode::NanOpenAp => {
            (Some(DEFAULT_SSID.to_owned()), Some(SHARED_CHANNEL), None)
        }
        DesiredTransportMode::NanWpa2Ap { ssid, .. } => {
            (Some(ssid.clone()), Some(SHARED_CHANNEL), None)
        }
        DesiredTransportMode::Off | DesiredTransportMode::Waiting => (None, None, None),
    };
    let freq_mhz = live_freq.or_else(|| mode_ch.filter(|c| *c > 0).map(channel_to_freq));
    let channel = live_freq.and_then(freq_to_channel).or(mode_ch);

    Ok(NetStatusResponse {
        iface: Some(iface),
        state: Some(mode_state_label(&mode, fallback_active).to_owned()),
        ssid,
        bssid: live_bssid.or(state_bssid).map(format_mac),
        freq_mhz,
        channel,
        rssi_dbm: live_rssi,
        power_save,
        link_local_v6,
        ipv4,
        gateway_v4: configured_gateway_v4,
        hostname,
        host_index,
        fallback_active: Some(fallback_active),
        roam_enabled: Some(policy.roam_interval_secs > 0 && pinned_bssid.is_none()),
        last_roam_reason,
        ap_iface,
    })
}

fn execute_bssid_switch_locked(
    radio: &Radio,
    runtime: &RuntimeContext,
    discovery: &Arc<LocalDiscovery>,
    req: NetBssidSwitchRequest,
) -> Result<NetBssidSwitchResponse, String> {
    let iface = runtime.owned_iface(req.iface.as_deref())?;
    let policy = runtime.policy(
        load_network_config(Some(&iface))
            .ok()
            .flatten()
            .map(|c| c.policy().clone())
            .unwrap_or_default(),
    );
    switch_to_bssid_locked(radio, runtime, discovery, &iface, req, &policy)
}

fn execute_configure_ip(
    runtime: &RuntimeContext,
    discovery: &Arc<LocalDiscovery>,
    req: NetConfigureIpRequest,
) -> Result<NetConfigureIpResponse, String> {
    let (active_ssid, device_id) = {
        let guard = runtime.lock_state();
        let active_ssid = match &guard.mode {
            DesiredTransportMode::Sta { ssid, .. } => Some(ssid.clone()),
            _ => None,
        };
        (active_ssid, guard.device_id)
    };
    let iface = runtime.owned_iface(req.iface.as_deref())?;
    let creds_opt = load_network_config(Some(&iface))
        .map_err(|error| format!("load network config: {error:#}"))?;
    let policy = creds_opt
        .as_ref()
        .map(|c| c.policy().clone())
        .unwrap_or_default();
    let profile = creds_opt.as_ref().and_then(|c| {
        active_ssid
            .as_deref()
            .and_then(|s| c.find_by_ssid(s))
            .or_else(|| c.profiles().first())
    });
    let hostname = system_hostname();
    let applied = apply_ip_configuration(
        &iface,
        profile,
        &policy,
        hostname.as_deref(),
        &device_id,
        discovery,
        IpOverrides {
            link_local_v6: req.link_local_v6,
            ipv4: req.ipv4,
            auto_ipv4: req.auto_ipv4,
            gateway_v4: req.gateway_v4,
            ipv6: req.ipv6,
            gateway_v6: req.gateway_v6,
            dhcp: req.dhcp,
        },
    )?;
    record_ip_result(runtime, &applied);
    Ok(NetConfigureIpResponse {
        iface: Some(iface),
        link_local_v6: applied.link_local_v6.map(|a| a.to_string()),
        ipv4: applied.ipv4,
        gateway_v4: applied.gateway_v4,
        dhcp_started: Some(applied.dhcp_started),
    })
}

fn apply_transport_set(
    radio: &Radio,
    runtime: &RuntimeContext,
    discovery: &Arc<LocalDiscovery>,
    request: TransportSetRequest,
) -> Result<TransportSetResponse, String> {
    // Tag 1 is canonical ESP `sta` (0=off, 1=STA), while legacy callers may pass 6=NAN.
    // Independent per-bearer flags `ap=1` or `now=1` with `sta=0`/omitted select NAN/AP mode.
    let mode = match request.mode {
        Some(MODE_OFF) if request.ap == Some(1) || request.now == Some(1) => MODE_NAN,
        Some(other) => other,
        None => MODE_NAN,
    };
    let iface = runtime.owned_iface(request.iface.as_deref())?;
    let policy = runtime.policy(
        load_network_config(Some(&iface))
            .ok()
            .flatten()
            .map(|c| c.policy().clone())
            .unwrap_or_default(),
    );
    match mode {
        MODE_OFF => {
            let (prev_mode, prev_sup, prev_vif) = take_runtime_for_transition(runtime);
            cleanup_sta_ap_resources(prev_mode, prev_sup, prev_vif);
            radio
                .stop_and_release()
                .map_err(|error| format!("{error:#}"))?;
            Ok(TransportSetResponse::default())
        }
        MODE_NAN => {
            if request
                .channel
                .is_some_and(|channel| channel != SHARED_CHANNEL)
            {
                return Err(format!(
                    "the shared channel is {SHARED_CHANNEL}, not {:?}",
                    request.channel
                ));
            }
            let ap_passphrase = request
                .ap_passphrase
                .as_deref()
                .or(request.passphrase.as_deref())
                .filter(|s| !s.is_empty());
            let wants_wpa2_ap = ap_passphrase.is_some() || request.open == Some(false);
            if wants_wpa2_ap {
                let passphrase = ap_passphrase.unwrap_or(DEFAULT_AP_PASSPHRASE);
                if !(8..=63).contains(&passphrase.len()) || passphrase.contains('\0') {
                    return Err(
                        "transport.set passphrase must contain 8 through 63 non-NUL bytes"
                            .to_owned(),
                    );
                }
            }
            enter_nan_ap_mode(
                radio,
                runtime,
                discovery,
                &iface,
                &policy,
                wants_wpa2_ap,
                false,
                request.ap_ssid.as_deref().or(request.ssid.as_deref()),
                ap_passphrase,
            )?;
            Ok(TransportSetResponse::default())
        }
        MODE_STA => {
            let infra = load_network_config(Some(&iface))
                .map_err(|error| format!("load infrastructure credentials: {error:#}"))?;
            let ssid = match request.ssid.as_deref().filter(|s| !s.is_empty()) {
                Some(ssid) => ssid.to_owned(),
                None => infra
                    .as_ref()
                    .map(|creds| creds.ssid().to_owned())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "transport.set mode=1 (STA) requires ssid or a default profile in net.toml / infra-sta.toml".to_owned())?,
            };
            let bssid =
                match request.bssid.as_deref().filter(|s| !s.is_empty()) {
                    Some(text) => Some(parse_mac(text).ok_or_else(|| {
                        format!("transport.set bssid={text:?} is not a MAC address")
                    })?),
                    None => None,
                };
            let supplied_passphrase = request.passphrase.as_deref().filter(|s| !s.is_empty());
            if let Some(passphrase) = supplied_passphrase
                && (!(8..=63).contains(&passphrase.len()) || passphrase.contains('\0'))
            {
                return Err(
                    "transport.set passphrase must contain 8 through 63 non-NUL bytes".to_owned(),
                );
            }
            if request.ap.unwrap_or(1) != 0
                && !(request.open == Some(true) && request.ap_passphrase.is_none())
                && let Some(ap_pass) = request.ap_passphrase.as_deref().filter(|s| !s.is_empty())
                && (!(8..=63).contains(&ap_pass.len()) || ap_pass.contains('\0'))
            {
                return Err(
                    "transport.set ap_passphrase must contain 8 through 63 non-NUL bytes"
                        .to_owned(),
                );
            }
            let matched_profile = infra.as_ref().and_then(|creds| creds.find_by_ssid(&ssid));
            let sta_explicit_open = request.open == Some(true)
                && (request.ap == Some(0)
                    || (supplied_passphrase.is_none() && matched_profile.is_none()));

            if sta_explicit_open || (supplied_passphrase.is_none() && matched_profile.is_none()) {
                if request.open == Some(false) {
                    return Err(format!("no WPA credentials found for SSID {ssid:?}"));
                }
                let (prev_mode, prev_sup, prev_vif) = take_runtime_for_transition(runtime);
                cleanup_sta_ap_resources(prev_mode, prev_sup, prev_vif);
                radio
                    .stop_and_release()
                    .map_err(|error| format!("{error:#}"))?;
                let channel = request.channel.unwrap_or(SHARED_CHANNEL);
                if !((1..=14).contains(&channel) || (32..=177).contains(&channel)) {
                    return Err(format!(
                        "open STA channel {channel} is outside 2.4/5 GHz ranges"
                    ));
                }
                let freq = channel_to_freq(channel);
                let index = ifindex(&iface).map_err(|error| format!("{error:#}"))?;
                let socket = Nl80211Socket::open().map_err(|error| format!("{error:#}"))?;
                socket
                    .set_interface_type(index, NL80211_IFTYPE_STATION)
                    .map_err(|error| format!("{error:#}"))?;
                let up = link_up_confirmed(&iface, 3);
                if up.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                    return Err(format!("failed to bring {iface} up: {up}"));
                }
                socket
                    .connect_open(index, &ssid, freq, bssid)
                    .map_err(|error| format!("{error:#}"))?;
                let deadline = Instant::now() + Duration::from_secs(8);
                loop {
                    let peers = socket
                        .station_dump(index)
                        .map_err(|error| format!("{error:#}"))?;
                    if !peers.is_empty() {
                        break;
                    }
                    if Instant::now() >= deadline {
                        return Err(format!(
                            "timed out waiting for open STA association to {ssid:?}"
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                let device_id = runtime.lock_state().device_id;
                let hostname = system_hostname();
                let _ = apply_interface_baseline(
                    &iface,
                    &policy,
                    &device_id,
                    hostname.as_deref(),
                    discovery,
                );
                let (ap_mode, open_ap_vif) =
                    start_sta_concurrent_ap(&iface, channel, &request, None);
                let nan_coexist = channel > 0 && request.now != Some(2);
                if nan_coexist && let Err(error) = radio.start_monitor_only(channel) {
                    tracing::warn!(
                        error = %format!("{error:#}"),
                        channel,
                        "lmesh_sta_monitor_unavailable"
                    );
                }
                let _ = set_interface_power_save(&iface, policy.power_save);
                if let Ok(applied) = apply_ip_configuration(
                    &iface,
                    matched_profile,
                    &policy,
                    hostname.as_deref(),
                    &device_id,
                    discovery,
                    IpOverrides::default(),
                ) {
                    record_ip_result(runtime, &applied);
                }
                let mut guard = runtime.lock_state();
                guard.iface = iface;
                guard.mode = DesiredTransportMode::Sta {
                    ssid,
                    channel,
                    nan_coexist,
                    ap_mode,
                };
                guard.open_ap_vif = open_ap_vif;
                guard.current_bssid = bssid;
                guard.pinned_bssid = bssid;
                guard.fallback_active = false;
                return Ok(TransportSetResponse::default());
            }

            let wpa_profile = if let Some(passphrase) = supplied_passphrase {
                build_wpa_network_profile(
                    &ssid,
                    InfrastructureSecurity::Wpa2Psk,
                    Some((passphrase, false)),
                    bssid.or_else(|| matched_profile.and_then(|p| p.bssid())),
                    matched_profile.and_then(|p| p.priority()),
                    matched_profile.and_then(|p| p.bgscan()).map(str::to_owned),
                )?
            } else {
                let p = matched_profile.expect("checked Some above");
                let secret =
                    (!p.password().is_empty()).then_some((p.password(), p.psk_is_raw_hex()));
                build_wpa_network_profile(
                    &ssid,
                    p.security(),
                    secret,
                    bssid.or_else(|| p.bssid()),
                    p.priority(),
                    p.bgscan().map(str::to_owned),
                )?
            };
            connect_sta_profile(
                radio,
                runtime,
                discovery,
                &iface,
                matched_profile,
                &ssid,
                wpa_profile,
                &policy,
                &request,
                false,
            )?;
            Ok(TransportSetResponse::default())
        }
        other => Err(format!(
            "unsupported transport.set mode {other}; expected {MODE_OFF} (Off), {MODE_STA} (STA), or {MODE_NAN} (NAN)"
        )),
    }
}

struct WifiScanHandler {
    iface: String,
    runtime: Arc<RuntimeContext>,
}

impl Handler for WifiScanHandler {
    fn call<'a>(&'a self, call: Call<'a>) -> Reply<'a> {
        Box::pin(async move {
            let id = call.record.id?;
            let req = decode_wifi_scan_fields(call.record.fields);
            let iface = self.iface.clone();
            let runtime = self.runtime.clone();
            let outcome =
                tokio::task::spawn_blocking(move || execute_wifi_scan(&iface, &runtime, req))
                    .await
                    .map_err(|error| error.to_string())
                    .and_then(|res| res);
            let mut out = [0u8; 2048];
            let used = match outcome {
                Ok(payload) => frpc::envelope::encode_numeric_response(
                    id,
                    &payload,
                    &mut out,
                )?,
                Err(message) => frpc::envelope::encode_numeric_error(
                    id,
                    message.as_bytes(),
                    &mut out,
                )?,
            };
            Some(out[..used].to_vec())
        })
    }
}

fn decode_wifi_scan_fields(fields: Option<&[u8]>) -> RawWifiScanRequest {
    let mut req = RawWifiScanRequest {
        fresh: false,
        last_results: false,
    };
    let Some(bytes) = fields else {
        return req;
    };
    let mut dec = fval::wire::Decoder::new(bytes);
    if dec.begin_tagged_or_map().is_err() {
        return req;
    }
    while !dec.at_container_end() {
        let Ok(tag) = dec.uint() else {
            break;
        };
        match tag {
            30 => {
                if let Ok(v) = dec.bool() {
                    req.fresh = v;
                } else {
                    break;
                }
            }
            31 => {
                if let Ok(v) = dec.bool() {
                    req.last_results = v;
                } else {
                    break;
                }
            }
            _ => {
                if dec.skip().is_err() {
                    break;
                }
            }
        }
    }
    req
}

fn is_direct_dmesh_ssid(ssid: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(ssid) else {
        return false;
    };
    text.eq_ignore_ascii_case(DEFAULT_SSID)
        || (text.starts_with("DIRECT-") && text.to_ascii_lowercase().ends_with("dmesh"))
}

fn execute_wifi_scan(
    iface: &str,
    runtime: &RuntimeContext,
    req: RawWifiScanRequest,
) -> Result<Vec<u8>, String> {
    let index = ifindex(iface).map_err(|error| format!("{error:#}"))?;
    let socket = Nl80211Socket::open().map_err(|error| format!("{error:#}"))?;
    let info = socket
        .interface_info(index)
        .map_err(|error| format!("{error:#}"))?;
    let is_ap = info.iftype == Some(NL80211_IFTYPE_AP);

    let mut did_fresh = false;
    if req.fresh && !req.last_results {
        if socket.trigger_scan(index, is_ap).is_ok() {
            did_fresh = true;
            let deadline = Instant::now() + Duration::from_millis(2_500);
            while Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(250));
                if let Ok(list) = socket.scan_dump(index)
                    && list.iter().any(|bss| bss.seen_ms_ago < 2_000)
                {
                    break;
                }
            }
        }
    }

    let mut bss_list = socket
        .scan_dump(index)
        .map_err(|error| format!("{error:#}"))?;
    if bss_list.is_empty() && !req.last_results && !did_fresh {
        if socket.trigger_scan(index, is_ap).is_ok() {
            did_fresh = true;
            std::thread::sleep(Duration::from_millis(1_500));
            bss_list = socket
                .scan_dump(index)
                .map_err(|error| format!("{error:#}"))?;
        }
    }

    // Sort strongest first and deduplicate by BSSID.
    bss_list.sort_by(|a, b| b.signal_dbm.cmp(&a.signal_dbm));
    let mut seen_bssids = Vec::new();
    let mut unique = Vec::new();
    for bss in bss_list {
        if !seen_bssids.contains(&bss.bssid) {
            seen_bssids.push(bss.bssid);
            unique.push(bss);
        }
    }

    let total_aps = unique.len().min(u16::MAX as usize) as u16;
    let direct_dmesh_aps = unique
        .iter()
        .filter(|bss| is_direct_dmesh_ssid(&bss.ssid))
        .count()
        .min(u16::MAX as usize) as u16;
    let age_ms = unique.iter().map(|bss| bss.seen_ms_ago).min().unwrap_or(0);

    let mut entries = [RawWifiScanEntry {
        ssid: [0u8; 32],
        ssid_len: 0,
        bssid: [0u8; 6],
        channel: 0,
        signal_dbm: -100,
    }; RAW_WIFI_SCAN_MAX_RECORDS];
    let count = unique.len().min(RAW_WIFI_SCAN_MAX_RECORDS);
    for (slot, bss) in entries.iter_mut().zip(unique.iter().take(count)) {
        let len = bss.ssid.len().min(32);
        slot.ssid[..len].copy_from_slice(&bss.ssid[..len]);
        slot.ssid_len = len as u8;
        slot.bssid = bss.bssid;
        slot.channel = bss.channel;
        slot.signal_dbm = bss.signal_dbm;
    }

    let mut configured_sta_ssid = [0u8; 32];
    let mut configured_sta_ssid_len = 0u8;
    let mut configured_sta_auth_mode = None;
    let mode_ssid = {
        let guard = runtime.lock_state();
        match &guard.mode {
            DesiredTransportMode::Sta { ssid, .. } => Some(ssid.clone()),
            _ => None,
        }
    };
    if let Some(ssid) = mode_ssid {
        let bytes = ssid.as_bytes();
        let len = bytes.len().min(32);
        configured_sta_ssid[..len].copy_from_slice(&bytes[..len]);
        configured_sta_ssid_len = len as u8;
        configured_sta_auth_mode = Some(3);
    } else if let Ok(Some(creds)) = load_network_config(Some(iface))
        && let Some(profile) = creds.find_by_ssid(creds.ssid())
    {
        let bytes = creds.ssid().as_bytes();
        let len = bytes.len().min(32);
        configured_sta_ssid[..len].copy_from_slice(&bytes[..len]);
        configured_sta_ssid_len = len as u8;
        configured_sta_auth_mode = Some(match profile.security() {
            InfrastructureSecurity::Open => 0,
            InfrastructureSecurity::Wpa2Psk => 3,
            InfrastructureSecurity::Wpa3Sae => 6,
        });
    }

    let response = RawWifiScanResponse {
        entries: count,
        total_aps,
        direct_dmesh_aps,
        age_ms,
        fresh: did_fresh,
        configured_sta_ssid,
        configured_sta_ssid_len,
        configured_sta_auth_mode,
    };
    let mut scan_cbor = [0u8; 1536];
    let used = encode_raw_wifi_scan_response(&entries[..count], response, &mut scan_cbor)
        .ok_or_else(|| "encode wifi.scan response".to_owned())?;
    Ok(scan_cbor[..used].to_vec())
}

/// `nan.wakeup {to}`: queue a targeted STA activation as an active Subscribe; with `pair`,
/// `nan.pair_wakeup {to}`, the invitation an unpaired device accepts to open its pairing window.
struct WakeupHandler {
    radio: Radio,
    pair: bool,
}

impl Handler for WakeupHandler {
    fn call<'a>(&'a self, call: Call<'a>) -> Reply<'a> {
        Box::pin(async move {
            let id = call.record.id?;
            // A wake is a NAN service-discovery request addressed to one device: sent
            // on NOW and NAN, now and in the next discovery windows. Linux and the
            // firmware sync on NOW when no Android device runs NAN.
            let outcome = wake_request(call.record, self.pair).map(|(target, record)| {
                self.radio.request(record, Some(target), true);
            });
            let mut out = [0u8; 160];
            let used = match outcome {
                Ok(()) => frpc::envelope::encode_numeric_response(
                    id,
                    &[fval::wire::op::TRUE],
                    &mut out,
                )?,
                Err(message) => frpc::envelope::encode_numeric_error(
                    id,
                    message.as_bytes(),
                    &mut out,
                )?,
            };
            Some(out[..used].to_vec())
        })
    }
}

fn wake_request(
    record: frpc::envelope::Record<'_>,
    pair: bool,
) -> Result<([u8; 6], Vec<u8>), String> {
    let name = if pair {
        "nan.pair_wakeup"
    } else {
        "nan.wakeup"
    };
    let target = if pair {
        dmesh_discovery::announce::decode_nan_pair_wakeup_request(record)
    } else {
        dmesh_discovery::announce::decode_nan_wakeup_request(record)
    }
    .ok_or_else(|| format!("{name} needs `to`, a MAC address"))?;
    if target == [0; 6] || target[0] & 1 != 0 {
        return Err(format!("{name} to must be a unicast MAC"));
    }
    if pair {
        let mut record = [0u8; 96];
        let used =
            dmesh_discovery::announce::encode_nan_pair_wakeup_request(target, 0, &mut record)
                .ok_or("encode pairing invitation")?;
        return Ok((target, record[..used].to_vec()));
    }
    let request = dmesh_discovery::control::Request::TransportSet {
        kind: dmesh_discovery::control::TransportKind::Sta,
        config: dmesh_discovery::control::TransportConfig {
            wake_target: Some(target),
            ..dmesh_discovery::control::TransportConfig::default()
        },
    };
    let mut record = [0u8; 96];
    let used = dmesh_discovery::control::encode_request(request, None, &mut record)
        .ok_or("encode targeted STA activation")?;
    Ok((target, record[..used].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reconcile_preserves_manual_mode_until_cleared() {
        let iface = "missing-test77";
        let (_, radio) = Radio::new::<quic_base::LazyPool>(
            RadioConfig::for_interface(iface),
            Arc::new(EngineObserver::default()),
        );
        let key = p256::SecretKey::from_slice(&[17; 32]).unwrap();
        let discovery = Arc::new(LocalDiscovery::new(Some(key)).await.unwrap());
        let rt = RuntimeContext::new(iface.into(), false, [0; 16]);
        let _op = rt.lock_op();
        rt.lock_state().explicit_override = true;
        let reconcile = || {
            reconcile_network_locked(&radio, &rt, &discovery, None, true, None)
                .unwrap()
                .state
        };
        assert_eq!(reconcile().as_deref(), Some("off"));
        rt.lock_state().explicit_override = false;
        assert_eq!(reconcile().as_deref(), Some("waiting"));
    }

    #[test]
    fn the_observer_ignores_everything_until_the_engine_exists() {
        let observer = EngineObserver::default();
        let seen = observer.nan([2, 0, 0, 0, 0, 1], None, &[b"not an announce".as_slice()]);
        assert!(seen.summary.is_none() && !seen.invalid_identity);
    }

    #[test]
    fn a_wake_request_for_a_unicast_mac_encodes_the_sta_activation() {
        let mut wire = [0u8; 96];
        let target = [0x02, 1, 2, 3, 4, 5];
        let used =
            dmesh_discovery::announce::encode_nan_wakeup_request(target, 7, &mut wire).unwrap();
        let record = frpc::envelope::decode(&wire[..used]).unwrap();
        let (to, bytes) = wake_request(record, false).unwrap();
        assert_eq!(to, target);
        assert!(!bytes.is_empty());
    }

    #[test]
    fn a_pair_wakeup_carries_the_pairing_invitation_not_the_sta_activation() {
        let mut wire = [0u8; 96];
        let target = [0x02, 1, 2, 3, 4, 5];
        let used = dmesh_discovery::announce::encode_nan_pair_wakeup_request(target, 7, &mut wire)
            .unwrap();
        let record = frpc::envelope::decode(&wire[..used]).unwrap();
        let (to, bytes) = wake_request(record, true).unwrap();
        assert_eq!(to, target);
        let sent = frpc::envelope::decode(&bytes).unwrap();
        assert_eq!(
            dmesh_discovery::announce::decode_nan_pair_wakeup_request(sent),
            Some(target)
        );
        // A plain wake request is not accepted as an invitation.
        let used =
            dmesh_discovery::announce::encode_nan_wakeup_request(target, 7, &mut wire).unwrap();
        let record = frpc::envelope::decode(&wire[..used]).unwrap();
        assert!(wake_request(record, true).is_err());
    }

    #[test]
    fn a_wake_request_for_a_multicast_mac_is_refused() {
        let mut wire = [0u8; 96];
        let used = dmesh_discovery::announce::encode_nan_wakeup_request(
            [0x01, 0, 0, 0, 0, 1],
            7,
            &mut wire,
        )
        .unwrap();
        let record = frpc::envelope::decode(&wire[..used]).unwrap();
        assert!(wake_request(record, false).unwrap_err().contains("unicast"));
    }

    #[test]
    fn a_mac_is_six_colon_separated_hex_bytes() {
        assert_eq!(
            parse_mac("02:a1:b2:c3:d4:e5"),
            Some([0x02, 0xa1, 0xb2, 0xc3, 0xd4, 0xe5])
        );
        assert_eq!(parse_mac("udp://[fe80::1]"), None);
        assert_eq!(parse_mac("02:a1:b2:c3:d4"), None);
        assert_eq!(parse_mac("02:a1:b2:c3:d4:e5:f6"), None);
    }

    fn observer_with_engine(seed: &[u8]) -> (EngineObserver, Arc<Engine>) {
        let engine = Arc::new(Engine::new(
            Arc::new(dmesh_discovery::UnsignedIdentity::from_seed(seed)),
            Arc::new(dmesh_discovery::NoFacts),
        ));
        let observer = EngineObserver::default();
        observer.engine.set(engine.clone()).ok();
        (observer, engine)
    }

    #[test]
    fn a_now_discovery_request_is_answered_with_a_reply_that_resolves_its_waiter() {
        // We (B) hear a request from A on NOW and answer; A, waiting on that id,
        // hears the reply on NOW and is resolved: the same exchange as UDP.
        let (b, _) = observer_with_engine(b"b");
        let (a, a_engine) = observer_with_engine(b"a");
        let id = 99;
        let waiting = a_engine.expect_response(id);
        let mut request = [0u8; 96];
        let used = dmesh_discovery::announce::encode_discovery_request(id, &mut request).unwrap();
        let a_mac = [0x02, 0, 0, 0, 0, 0xa];
        let b_mac = [0x02, 0, 0, 0, 0, 0xb];
        let reply = b
            .now(a_mac, None, NowKind::Discovery, &request[..used])
            .expect("a request must be answered");
        assert!(a.now(b_mac, None, NowKind::Discovery, &reply).is_none());
        let device = waiting.recv_timeout(Duration::from_millis(200)).unwrap();
        assert!(device.observations.contains_key("now"));
    }

    #[test]
    fn nan_service_info_and_now_discovery_land_in_one_inventory_with_their_own_bearers() {
        let (observer, engine) = observer_with_engine(b"me");
        let (other, other_engine) = observer_with_engine(b"other");
        let announce = other_engine.local_announce().unwrap();
        let mut wire = [0u8; 256];
        let used = dmesh_discovery::announce::encode(announce, &mut wire).unwrap();
        let peer = [0x02, 1, 2, 3, 4, 5];
        let seen = observer.nan(peer, None, &[&wire[..used]]);
        assert!(seen.summary.is_some());
        assert!(
            observer
                .now(peer, None, NowKind::Discovery, &wire[..used])
                .is_none()
        );
        let devices = engine.devices();
        assert_eq!(devices.len(), 1);
        assert!(devices[0].observations.contains_key("nan"));
        assert!(devices[0].observations.contains_key("now"));
        let _ = other;
    }

    #[test]
    fn empty_nan_and_now_frames_do_not_record_empty_announces() {
        let (observer, engine) = observer_with_engine(b"me");
        let peer_nan = [0x20, 0x6e, 0xf1, 0x13, 0xa4, 0x00];
        let peer_now = [0x98, 0x88, 0xe0, 0x01, 0x29, 0x14];
        observer.nan(peer_nan, None, &[]);
        observer.now(peer_now, None, NowKind::Sync, &[]);
        let view = engine.discovered_view();
        assert!(view.is_empty());
    }

    #[test]
    fn outbound_now_payload_is_wrapped_in_now_sync_envelope() {
        let nan = Arc::new(Mutex::new(dmesh_rawnan::NanState::new(
            dmesh_rawnan::NAN_CLUSTER_STALE_AFTER_US,
        )));
        let local = [0x74, 0x19, 0xf8, 0x17, 0xde, 0x65];
        let mut request = [0u8; 96];
        let used = dmesh_discovery::announce::encode_discovery_request(42, &mut request).unwrap();
        let wrapped = dmesh_rawnan::linux::wrap_now_sync_payload(local, &nan, &request[..used]);
        let parsed = dmesh_rawnan::parse_now_sync_body(&wrapped).expect("valid NOW_SYNC body");
        assert_eq!(parsed.service_info, &request[..used]);
    }

    #[test]
    fn open_ap_vif_name_stays_within_linux_ifname_limit() {
        assert_eq!(open_ap_iface_name("wlan0"), "wlan0ap");
        let long = open_ap_iface_name("wlx1234567890abcdef");
        assert!(long.len() <= MAX_IFACE_LEN);
        assert!(long.ends_with("ap"));
    }

    #[test]
    fn automatic_interface_excludes_child_vifs_and_respects_radio_binding() {
        let names = ["eth0", "wlan0ap", "wlan0mon", "wlan11", "wlan2"];
        assert_eq!(
            detect_wlan(names.into_iter().map(str::to_owned)).as_deref(),
            Some("wlan2")
        );
        let rt = RuntimeContext::new("wlan2".into(), false, [0; 16]);
        assert_eq!(rt.owned_iface(None).unwrap(), "wlan2");
        assert!(rt.owned_iface(Some("wlan0")).is_err());
        rt.lock_state().power_save = Some(true);
        assert!(rt.policy(NetworkPolicy::default()).power_save);
    }

    #[test]
    fn completed_sta_only_reuses_the_target_profile() {
        let mut status =
            lmesh_wpa::parse_wpa_status("wpa_state=COMPLETED\nssid=home\nbssid=01:01:01:01:01:01");
        assert!(sta_matches(&status, "home", None, Some([1; 6])));
        assert!(!sta_matches(&status, "home", None, Some([2; 6])));
        assert!(!sta_matches(&status, "home", Some("work"), None));
        assert!(!sta_matches(&status, "work", None, None));
        status.wpa_state = "INACTIVE".into();
        assert!(!sta_matches(&status, "home", None, None));
    }

    #[test]
    fn build_wpa_network_profile_supports_open_passphrase_and_raw_hex() {
        let open = build_wpa_network_profile(
            "guest",
            InfrastructureSecurity::Open,
            None,
            None,
            Some(5),
            None,
        )
        .unwrap();
        assert!(open.psk.is_none());
        assert_eq!(open.priority, Some(5));

        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let raw = build_wpa_network_profile(
            "PeninsulaRobotics",
            InfrastructureSecurity::Wpa2Psk,
            Some((hex, true)),
            None,
            None,
            Some("simple:60:-75:600".to_owned()),
        )
        .unwrap();
        assert!(matches!(raw.psk, Some(lmesh_wpa::WpaPsk::RawHex(_))));
        assert_eq!(raw.bgscan.as_deref(), Some("simple:60:-75:600"));

        assert!(
            build_wpa_network_profile(
                "bad",
                InfrastructureSecurity::Wpa2Psk,
                Some(("short", true)),
                None,
                None,
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn ipv6_rs_retry_interval_backs_off_to_cap() {
        let expected = [30, 60, 120, 240, 300, 300];
        for (attempts, secs) in expected.iter().enumerate() {
            assert_eq!(
                ipv6_rs_retry_interval(attempts as u32),
                Duration::from_secs(*secs)
            );
        }
    }

    #[tokio::test]
    async fn unmanaged_off_recovery_respects_manual_override() {
        assert!(should_recover_from_unmanaged_mode(
            false,
            &DesiredTransportMode::Off,
            true
        ));
        assert!(should_recover_from_unmanaged_mode(
            false,
            &DesiredTransportMode::Waiting,
            true
        ));
        assert!(!should_recover_from_unmanaged_mode(
            true,
            &DesiredTransportMode::Off,
            true
        ));
        assert!(!should_recover_from_unmanaged_mode(
            false,
            &DesiredTransportMode::Off,
            false
        ));
        assert!(!should_recover_from_unmanaged_mode(
            false,
            &DesiredTransportMode::NanOpenAp,
            true
        ));

        let iface = "missing-test77";
        let (_, radio) = Radio::new::<quic_base::LazyPool>(
            RadioConfig::for_interface(iface),
            Arc::new(EngineObserver::default()),
        );
        let key = p256::SecretKey::from_slice(&[19; 32]).unwrap();
        let discovery = Arc::new(LocalDiscovery::new(Some(key)).await.unwrap());
        let rt = RuntimeContext::new(iface.into(), false, [0; 16]);
        let _op = rt.lock_op();
        rt.lock_state().explicit_override = true;
        assert!(!maintain_network_locked(&radio, &rt, &discovery).unwrap());
        assert_eq!(rt.lock_state().mode, DesiredTransportMode::Off);
    }

    #[test]
    fn mode_state_label_reports_fallback_and_modes() {
        assert_eq!(
            mode_state_label(&DesiredTransportMode::Waiting, false),
            "waiting"
        );
        assert_eq!(
            mode_state_label(&DesiredTransportMode::NanOpenAp, true),
            "fallback_ap"
        );
        assert_eq!(
            mode_state_label(&DesiredTransportMode::NanOpenAp, false),
            "nan_open_ap"
        );
        assert_eq!(
            mode_state_label(
                &DesiredTransportMode::Sta {
                    ssid: "costin".to_owned(),
                    channel: 44,
                    nan_coexist: true,
                    ap_mode: StaApMode::None,
                },
                false,
            ),
            "sta"
        );
    }
}
