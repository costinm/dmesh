//! Runtime configuration contract for `lmesh` (`proto/lmesh.proto`).
//!
//! Loaded from `LMESH_CONFIG_FILE` (explicit) or `$HOME/etc/lmesh.toml` /
//! `/home/admin/etc/lmesh/lmesh.toml` (when present). Precedence is always
//! `FD > env > config file > proto default`.

use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Fallback system path for `lmesh.toml` when neither `LMESH_CONFIG_FILE` nor
/// `$HOME/etc/lmesh.toml` is present.
pub const DEFAULT_LMESH_CONFIG_FILE: &str = "/home/admin/etc/lmesh/lmesh.toml";

/// One additional radio adapter declared under `[[radios]]` in `lmesh.toml`
/// (`mesh.lmesh.RadioAdapterConfig`).
#[derive(Debug, Clone, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RadioAdapterConfig {
    #[serde(default)]
    pub id: Option<String>,
    pub kind: String,
    #[serde(default)]
    pub medium: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub baud: Option<u32>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// Retention bounds for the local SQLite frame store (`mesh.lmesh.StoreConfig`).
#[derive(Debug, Clone, Default, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StoreConfig {
    #[serde(default)]
    pub max_age_hours: Option<u64>,
    #[serde(default)]
    pub max_messages: Option<u64>,
}

/// Runtime configuration file matching `mesh.lmesh.LmeshConfig` (`proto/lmesh.proto`).
#[derive(Debug, Clone, Default, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LmeshConfig {
    #[serde(default)]
    pub interfaces: Option<Vec<String>>,
    #[serde(default)]
    pub net_config: Option<String>,
    #[serde(default)]
    pub auth_file: Option<String>,
    #[serde(default)]
    pub settings_file: Option<String>,
    #[serde(default)]
    pub paired_devices_dir: Option<String>,
    #[serde(default)]
    pub nodes_dir: Option<String>,
    #[serde(default)]
    pub discovery_dir: Option<String>,
    #[serde(default)]
    pub discovery_domain: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub control_socket: Option<String>,
    #[serde(default)]
    pub mux_socket: Option<String>,
    #[serde(default)]
    pub wpa_runtime_dir: Option<String>,
    #[serde(default)]
    pub ap_backend: Option<String>,
    #[serde(default)]
    pub ap_channel: Option<u8>,
    #[serde(default)]
    pub announce_interval_secs: Option<u64>,
    #[serde(default)]
    pub udp6_networks: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub ble_coc_address: Option<String>,
    #[serde(default)]
    pub ble_coc_psm: Option<u16>,
    #[serde(default)]
    pub uart_port: Option<String>,
    #[serde(default)]
    pub uart_baud: Option<u32>,
    #[serde(default)]
    pub uart_socket: Option<String>,
    #[serde(default)]
    pub radios: Vec<RadioAdapterConfig>,
    #[serde(default)]
    pub store: Option<StoreConfig>,
}

/// Resolve the active `lmesh.toml` path: `LMESH_CONFIG_FILE`, else
/// `$HOME/etc/lmesh.toml` if present, else `/home/admin/etc/lmesh/lmesh.toml`.
pub fn lmesh_config_path() -> (PathBuf, bool) {
    if let Some(raw) = std::env::var_os("LMESH_CONFIG_FILE") {
        let trimmed = raw.to_string_lossy().trim().to_owned();
        if !trimmed.is_empty() {
            return (PathBuf::from(trimmed), true);
        }
    }
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        let candidate = PathBuf::from(home).join("etc").join("lmesh.toml");
        if candidate.is_file() {
            return (candidate, false);
        }
    }
    (PathBuf::from(DEFAULT_LMESH_CONFIG_FILE), false)
}

impl LmeshConfig {
    /// Parse `LmeshConfig` from a TOML file on disk.
    pub fn load_from(path: &Path) -> Result<Self> {
        let data = std::fs::read_to_string(path)
            .with_context(|| format!("read lmesh config {}", path.display()))?;
        toml::from_str(&data).with_context(|| format!("parse lmesh config {}", path.display()))
    }

    /// Load the active `lmesh.toml` if present. Fails if `LMESH_CONFIG_FILE` is
    /// explicitly set to a missing or malformed file.
    pub fn load() -> Result<Option<Self>> {
        let (path, explicit) = lmesh_config_path();
        if !path.is_file() {
            if explicit {
                anyhow::bail!("LMESH_CONFIG_FILE not found: {}", path.display());
            }
            return Ok(None);
        }
        Self::load_from(&path).map(Some)
    }

    /// Best-effort loader for internal helpers that already operate on defaults.
    pub fn load_best_effort() -> Option<Self> {
        Self::load().ok().flatten()
    }

    /// Map configured TOML fields to their canonical environment variables
    /// documented in `proto/lmesh.proto`.
    pub fn env_defaults(&self) -> Vec<(&'static str, String)> {
        fn push_non_empty(
            out: &mut Vec<(&'static str, String)>,
            key: &'static str,
            value: &Option<String>,
        ) {
            if let Some(v) = value.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                out.push((key, v.to_owned()));
            }
        }

        let mut out = Vec::new();
        if let Some(ifaces) = &self.interfaces {
            let joined = ifaces
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(",");
            out.push(("LMESH_INTERFACES", joined));
        }
        push_non_empty(&mut out, "LMESH_NET_CONFIG", &self.net_config);
        push_non_empty(&mut out, "LMESH_AUTH_FILE", &self.auth_file);
        push_non_empty(&mut out, "DMESH_SETTINGS_FILE", &self.settings_file);
        push_non_empty(&mut out, "DMESH_PAIRED_DEVICES_DIR", &self.paired_devices_dir);
        push_non_empty(&mut out, "DMESH_NODES_DIR", &self.nodes_dir);
        push_non_empty(&mut out, "LMESH_DISCOVERY_DIR", &self.discovery_dir);
        push_non_empty(&mut out, "DMESH_DISCOVERY_DOMAIN", &self.discovery_domain);
        push_non_empty(&mut out, "LMESH_DEVICE_ID", &self.device_id);
        push_non_empty(&mut out, "LMESH_CONTROL_SOCKET", &self.control_socket);
        push_non_empty(&mut out, "LMESH_MUX_UDS", &self.mux_socket);
        push_non_empty(&mut out, "LMESH_WPA_RUNTIME_DIR", &self.wpa_runtime_dir);
        push_non_empty(&mut out, "LMESH_AP_BACKEND", &self.ap_backend);
        if let Some(channel) = self.ap_channel {
            out.push(("LMESH_AP_CHANNEL", channel.to_string()));
        }
        if let Some(secs) = self.announce_interval_secs {
            out.push(("LMESH_ANNOUNCE_INTERVAL_SECS", secs.to_string()));
        }
        if let Some(networks) = &self.udp6_networks
            && !networks.is_empty()
        {
            let encoded = networks
                .iter()
                .map(|(label, ifaces)| format!("{label}={ifaces}"))
                .collect::<Vec<_>>()
                .join(";");
            out.push(("LMESH_UDP6_NETWORKS", encoded));
        }
        push_non_empty(&mut out, "LMESH_BLE_COC", &self.ble_coc_address);
        if let Some(psm) = self.ble_coc_psm {
            out.push(("LMESH_BLE_COC_PSM", format!("0x{psm:x}")));
        }
        push_non_empty(&mut out, "LMESH_UART", &self.uart_port);
        if let Some(baud) = self.uart_baud {
            out.push(("LMESH_UART_BAUD", baud.to_string()));
        }
        push_non_empty(&mut out, "LMESH_UART_SOCKET", &self.uart_socket);
        out
    }

    /// Populate unset canonical environment variables from this config file so
    /// every subsystem (`lmesh`, `lmesh-wifi`, `dmesh-discovery`) uniformly
    /// observes `env > config file > proto default`.
    pub fn apply_defaults_to_env(&self) {
        for (key, value) in self.env_defaults() {
            if std::env::var_os(key).is_none() {
                // SAFETY: caller invokes during single-threaded startup.
                unsafe { std::env::set_var(key, value) };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_covers_proto_fields_and_rejects_unknown() {
        let parsed: LmeshConfig = toml::from_str(
            r#"
            interfaces = ["wlan0", "wlan1"]
            net_config = "/home/net/net.toml"
            auth_file = "/home/net/etc/auth.toml"
            settings_file = "/home/net/etc/settings.conf"
            paired_devices_dir = "/home/net/etc/paired"
            nodes_dir = "/home/net/etc/nodes"
            discovery_dir = "/run/mesh/lmesh/discovery"
            discovery_domain = "h.webinf.info"
            device_id = "02:11:22:33:44:55"
            control_socket = "/run/mesh/lmesh/mesh.sock.fval"
            mux_socket = "/run/mesh/lmesh/mesh.mux.sock"
            wpa_runtime_dir = "/run/mesh/lmesh/wpa"
            ap_backend = "wpa2-ap"
            ap_channel = 6
            announce_interval_secs = 120
            ble_coc_address = "AA:BB:CC:DD:EE:FF"
            ble_coc_psm = 129
            uart_port = "/dev/ttyUSB0"
            uart_baud = 921600
            uart_socket = "/run/mesh/mesh-uart/mesh.sock.fval"

            [udp6_networks]
            costin = "wlan1,br-lan"

            [store]
            max_age_hours = 48
            max_messages = 20000

            [[radios]]
            id = "custom-nan"
            kind = "host-nan"
            medium = "nan"
            path = "rawnan:wlan1"
            enabled = true
            "#,
        )
        .expect("parse LmeshConfig");

        let map: BTreeMap<&'static str, String> = parsed.env_defaults().into_iter().collect();
        assert_eq!(map.get("LMESH_INTERFACES").map(String::as_str), Some("wlan0,wlan1"));
        assert_eq!(map.get("LMESH_BLE_COC_PSM").map(String::as_str), Some("0x81"));
        assert_eq!(map.get("LMESH_UDP6_NETWORKS").map(String::as_str), Some("costin=wlan1,br-lan"));
        assert_eq!(parsed.radios.len(), 1);
        assert_eq!(parsed.store.as_ref().and_then(|s| s.max_age_hours), Some(48));

        for retired in [
            "legacy_wifi_iface = 'wlan0'",
            "raw_action_burst_gap_ms = 5",
            "wifi_rate_profile = 'auto'",
            "discovery_log = '/tmp/disc.jsonl'",
        ] {
            assert!(
                toml::from_str::<LmeshConfig>(retired).is_err(),
                "retired/unknown field {retired} must be rejected"
            );
        }
    }
}
