//! Private, boot-time infrastructure STA credentials and host network policy.
//!
//! DMesh radio topology is derived from the service-owned interface. This file
//! holds the optional upstream Wi-Fi STA profiles (`infra-sta.toml`, `net.toml`,
//! or `wpa_supplicant.conf`) and host IP/roaming policy without ever exposing
//! secret material in debug output or status RPCs.

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::{env, fs};

/// Deployment secret, shared by the lmesh service that owns the selected
/// interface. Future identity key/certificate material belongs in this private
/// file rather than normal lmesh configuration.
pub const INFRA_STA_CREDENTIALS_PATH: &str = "/home/admin/etc/lmesh/infra-sta.toml";

const DEFAULT_ROAM_INTERVAL_SECS: u64 = 60;
const DEFAULT_ROAM_RSSI_THRESHOLD_DBM: i8 = -72;
const DEFAULT_ROAM_HYSTERESIS_DBM: u8 = 8;
const DEFAULT_STA_RETRY_INTERVAL_SECS: u64 = 180;
const DEFAULT_IPV4_AUTO_BASE: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 0);
const DEFAULT_IPV4_PREFIX: u8 = 22;

fn env_dns_servers() -> Option<Vec<IpAddr>> {
    let raw = env::var("LMESH_DNS_SERVERS").ok()?;
    if raw.trim().is_empty() {
        return None;
    }
    let parsed: Vec<IpAddr> = raw
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .collect();
    (!parsed.is_empty()).then_some(parsed)
}

fn default_dns_servers() -> Vec<IpAddr> {
    env_dns_servers().unwrap_or_else(|| {
        vec![
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        ]
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialsToml {
    #[serde(default)]
    ssid: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    psk: Option<String>,
    #[serde(default)]
    security: Option<String>,
    #[serde(default)]
    networks: Vec<NetworkToml>,
    #[serde(default)]
    iface: Option<String>,
    #[serde(default)]
    power_save: Option<bool>,
    #[serde(default)]
    roam_interval_secs: Option<u64>,
    #[serde(default)]
    roam_rssi_threshold_dbm: Option<i8>,
    #[serde(default)]
    roam_hysteresis_dbm: Option<u8>,
    #[serde(default)]
    sta_retry_interval_secs: Option<u64>,
    #[serde(default)]
    fallback_ap_backend: Option<String>,
    #[serde(default)]
    ipv6_link_local: Option<String>,
    #[serde(default)]
    ipv4_auto: Option<bool>,
    #[serde(default)]
    ipv4_auto_base: Option<String>,
    #[serde(default)]
    ipv4_prefix: Option<u8>,
    #[serde(default)]
    default_gateway: Option<String>,
    #[serde(default)]
    dns: Option<Vec<String>>,
    #[serde(default)]
    dhcp: Option<bool>,
    #[serde(default)]
    resolv_conf: Option<String>,
    #[serde(default)]
    wpa_conf: Option<String>,
}

impl CredentialsToml {
    fn has_policy_fields(&self) -> bool {
        self.iface.is_some()
            || self.power_save.is_some()
            || self.roam_interval_secs.is_some()
            || self.roam_rssi_threshold_dbm.is_some()
            || self.roam_hysteresis_dbm.is_some()
            || self.sta_retry_interval_secs.is_some()
            || self.fallback_ap_backend.is_some()
            || self.ipv6_link_local.is_some()
            || self.ipv4_auto.is_some()
            || self.ipv4_auto_base.is_some()
            || self.ipv4_prefix.is_some()
            || self.default_gateway.is_some()
            || self.dns.is_some()
            || self.dhcp.is_some()
            || self.resolv_conf.is_some()
            || self.wpa_conf.is_some()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkToml {
    ssid: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    psk: Option<String>,
    #[serde(default)]
    security: Option<String>,
    #[serde(default)]
    priority: Option<i32>,
    #[serde(default)]
    bssid: Option<String>,
    #[serde(default)]
    bgscan: Option<String>,
    #[serde(default)]
    default_gateway: Option<String>,
    #[serde(default)]
    ipv4_address: Option<String>,
    #[serde(default)]
    #[serde(alias = "netmask")]
    ipv4_netmask: Option<String>,
    #[serde(default)]
    ipv4_prefix: Option<u8>,
    #[serde(default)]
    ipv4_auto: Option<bool>,
    #[serde(default)]
    ipv6_address: Option<String>,
    #[serde(default)]
    ipv6_prefix: Option<u8>,
    #[serde(default)]
    ipv6_gateway: Option<String>,
    #[serde(default)]
    dns: Option<Vec<String>>,
    #[serde(default)]
    dhcp: Option<bool>,
}

/// Host-wide network setup, IP, power-save, and BSSID roaming defaults.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkPolicy {
    pub iface: Option<String>,
    pub power_save: bool,
    pub roam_interval_secs: u64,
    pub roam_rssi_threshold_dbm: i8,
    pub roam_hysteresis_dbm: u8,
    pub sta_retry_interval_secs: u64,
    pub fallback_ap_backend: Option<String>,
    pub ipv6_link_local: Option<String>,
    pub ipv4_auto: bool,
    pub ipv4_auto_base: Ipv4Addr,
    pub ipv4_prefix: u8,
    pub default_gateway: Option<IpAddr>,
    pub dns: Vec<IpAddr>,
    pub dhcp: bool,
    pub resolv_conf: Option<String>,
    pub wpa_conf: Option<String>,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            iface: None,
            power_save: false,
            roam_interval_secs: DEFAULT_ROAM_INTERVAL_SECS,
            roam_rssi_threshold_dbm: DEFAULT_ROAM_RSSI_THRESHOLD_DBM,
            roam_hysteresis_dbm: DEFAULT_ROAM_HYSTERESIS_DBM,
            sta_retry_interval_secs: DEFAULT_STA_RETRY_INTERVAL_SECS,
            fallback_ap_backend: None,
            ipv6_link_local: None,
            ipv4_auto: false,
            ipv4_auto_base: DEFAULT_IPV4_AUTO_BASE,
            ipv4_prefix: DEFAULT_IPV4_PREFIX,
            default_gateway: None,
            dns: default_dns_servers(),
            dhcp: false,
            resolv_conf: None,
            wpa_conf: None,
        }
    }
}

/// Validated credentials and host network policy. Do not derive `Debug`,
/// `Serialize`, or `Clone`: those conveniences make accidental secret logging
/// too easy.
pub struct InfrastructureCredentials {
    profiles: Vec<InfrastructureProfile>,
    policy: NetworkPolicy,
}

pub struct InfrastructureProfile {
    ssid: String,
    password: String,
    psk_is_raw_hex: bool,
    security: InfrastructureSecurity,
    priority: Option<i32>,
    bssid: Option<[u8; 6]>,
    bgscan: Option<String>,
    default_gateway: Option<IpAddr>,
    ipv4_address: Option<Ipv4Addr>,
    ipv4_prefix: Option<u8>,
    ipv4_auto: Option<bool>,
    ipv6_address: Option<Ipv6Addr>,
    ipv6_prefix: Option<u8>,
    ipv6_gateway: Option<Ipv6Addr>,
    dns: Vec<IpAddr>,
    dhcp: Option<bool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InfrastructureSecurity {
    Open,
    Wpa2Psk,
    Wpa3Sae,
}

impl InfrastructureSecurity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Wpa2Psk => "wpa2-psk",
            Self::Wpa3Sae => "wpa3-sae",
        }
    }
}

impl InfrastructureCredentials {
    pub fn ssid(&self) -> &str {
        self.profiles.first().map(|p| p.ssid.as_str()).unwrap_or("")
    }

    pub fn password(&self) -> &str {
        self.profiles
            .first()
            .map(|p| p.password.as_str())
            .unwrap_or("")
    }

    pub fn profiles(&self) -> &[InfrastructureProfile] {
        &self.profiles
    }

    pub fn policy(&self) -> &NetworkPolicy {
        &self.policy
    }

    pub fn find_by_ssid(&self, ssid: &str) -> Option<&InfrastructureProfile> {
        self.profiles.iter().find(|profile| profile.ssid == ssid)
    }

    pub fn redacted_status(&self) -> Value {
        json!({
            "configured": !self.profiles.is_empty(),
            "power_save": self.policy.power_save,
            "ipv4_auto": self.policy.ipv4_auto,
            "dhcp": self.policy.dhcp,
            "networks": self.profiles.iter().map(InfrastructureProfile::redacted_status).collect::<Vec<_>>(),
        })
    }
}

impl InfrastructureProfile {
    pub fn ssid(&self) -> &str {
        &self.ssid
    }

    pub fn password(&self) -> &str {
        &self.password
    }

    pub const fn psk_is_raw_hex(&self) -> bool {
        self.psk_is_raw_hex
    }

    pub const fn security(&self) -> InfrastructureSecurity {
        self.security
    }

    pub const fn priority(&self) -> Option<i32> {
        self.priority
    }

    pub const fn bssid(&self) -> Option<[u8; 6]> {
        self.bssid
    }

    pub fn bgscan(&self) -> Option<&str> {
        self.bgscan.as_deref()
    }

    pub fn resolve_ipv4(
        &self,
        hostname: Option<&str>,
        policy: &NetworkPolicy,
    ) -> Option<(Ipv4Addr, u8)> {
        if let Some(addr) = self.ipv4_address {
            return Some((addr, self.ipv4_prefix.unwrap_or(policy.ipv4_prefix)));
        }
        let auto = self.ipv4_auto.unwrap_or(policy.ipv4_auto);
        if auto && let Some(hostname) = hostname {
            return auto_ipv4_for_hostname(
                hostname,
                policy.ipv4_auto_base,
                self.ipv4_prefix.unwrap_or(policy.ipv4_prefix),
            );
        }
        None
    }

    pub fn resolve_ipv4_gateway(&self, policy: &NetworkPolicy) -> Option<Ipv4Addr> {
        match self.default_gateway.or(policy.default_gateway) {
            Some(IpAddr::V4(v4)) => Some(v4),
            _ => None,
        }
    }

    pub fn resolve_ipv6(&self) -> Option<(Ipv6Addr, u8)> {
        self.ipv6_address
            .map(|addr| (addr, self.ipv6_prefix.unwrap_or(64)))
    }

    pub fn resolve_ipv6_gateway(&self, policy: &NetworkPolicy) -> Option<Ipv6Addr> {
        if let Some(v6) = self.ipv6_gateway {
            return Some(v6);
        }
        match self.default_gateway.or(policy.default_gateway) {
            Some(IpAddr::V6(v6)) => Some(v6),
            _ => None,
        }
    }

    pub fn dns_servers<'a>(&'a self, policy: &'a NetworkPolicy) -> &'a [IpAddr] {
        if !self.dns.is_empty() {
            &self.dns
        } else {
            &policy.dns
        }
    }

    pub fn dhcp_enabled(&self, policy: &NetworkPolicy) -> bool {
        self.dhcp.unwrap_or(policy.dhcp)
    }

    fn redacted_status(&self) -> Value {
        json!({
            "ssid": self.ssid,
            "password_present": !self.password.is_empty(),
            "security": self.security.as_str(),
            "priority": self.priority,
            "default_gateway": self.default_gateway.is_some(),
            "ipv4_static": self.ipv4_address.is_some(),
            "ipv4_auto": self.ipv4_auto,
            "ipv6_static": self.ipv6_address.is_some(),
        })
    }
}

/// Read the system hostname from `/proc/sys/kernel/hostname`, falling back to
/// `HOSTNAME` in the process environment or `/z/c/initos/etc/hostname`.
pub fn system_hostname() -> Option<String> {
    if let Ok(raw) = fs::read_to_string("/proc/sys/kernel/hostname") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && trimmed != "(none)" {
            return Some(trimmed.to_owned());
        }
    }
    if let Some(env_host) = env::var("HOSTNAME")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s != "(none)")
    {
        return Some(env_host);
    }
    fs::read_to_string("/z/c/initos/etc/hostname")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s != "(none)")
}

/// Extract numeric host index from short hostname `host<N>` (ignoring domain
/// suffix). For example `host4` -> `Some(4)`, `host6.h.webinf.info` -> `Some(6)`.
pub fn host_index_from_hostname(hostname: &str) -> Option<u16> {
    let short = hostname.trim().split('.').next()?.trim();
    let prefix = short.get(..4)?;
    if !prefix.eq_ignore_ascii_case("host") {
        return None;
    }
    let digits = &short[4..];
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let idx: u16 = digits.parse().ok()?;
    (1..=65534).contains(&idx).then_some(idx)
}

/// Derive a deterministic static IPv4 address from `hostname` (`host<N>`) and
/// `base`/`prefix`, e.g. `host4` + `192.168.0.0/22` -> `192.168.0.4/22`.
pub fn auto_ipv4_for_hostname(
    hostname: &str,
    base: Ipv4Addr,
    prefix: u8,
) -> Option<(Ipv4Addr, u8)> {
    if prefix > 30 {
        return None;
    }
    let idx = host_index_from_hostname(hostname)?;
    let base_u32 = u32::from(base);
    let ip_u32 = base_u32.checked_add(u32::from(idx))?;
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    };
    if (base_u32 & mask) != (ip_u32 & mask) {
        return None;
    }
    let host_bits = ip_u32 & !mask;
    if host_bits == 0 || host_bits == !mask {
        return None;
    }
    Some((Ipv4Addr::from(ip_u32), prefix))
}

fn validate_secret_and_security(
    security: InfrastructureSecurity,
    password: Option<String>,
    psk: Option<String>,
    path: &Path,
) -> Result<(String, bool)> {
    if password.is_some() && psk.is_some() {
        bail!(
            "infrastructure credential file {} sets both password and psk",
            path.display()
        );
    }
    let raw = password.or(psk);
    match (security, raw) {
        (InfrastructureSecurity::Open, Some(_)) => bail!(
            "infrastructure credential file {} configures password/psk on an open network",
            path.display()
        ),
        (InfrastructureSecurity::Open, None) => Ok((String::new(), false)),
        (InfrastructureSecurity::Wpa2Psk | InfrastructureSecurity::Wpa3Sae, None) => bail!(
            "infrastructure credential file {} has no password",
            path.display()
        ),
        (_, Some(secret)) => {
            if secret.contains('\0') {
                bail!(
                    "infrastructure credential file {} has an invalid WPA password",
                    path.display()
                );
            }
            if security == InfrastructureSecurity::Wpa2Psk && is_raw_hex_psk(&secret) {
                Ok((secret.to_ascii_lowercase(), true))
            } else if (8..=63).contains(&secret.len()) {
                Ok((secret, false))
            } else {
                bail!(
                    "infrastructure credential file {} has an invalid WPA password",
                    path.display()
                );
            }
        }
    }
}

fn is_raw_hex_psk(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_mac_str(value: &str) -> Result<[u8; 6]> {
    let mut out = [0_u8; 6];
    let mut parts = value.trim().split(':');
    for slot in &mut out {
        let part = parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("invalid MAC address {value:?}"))?;
        *slot = u8::from_str_radix(part, 16)
            .with_context(|| format!("invalid MAC byte in {value:?}"))?;
    }
    if parts.next().is_some() {
        bail!("invalid MAC address {value:?}");
    }
    Ok(out)
}

fn parse_toml_credentials(
    path: &Path,
    allow_policy_only: bool,
) -> Result<InfrastructureCredentials> {
    let contents = fs::read_to_string(path)
        .with_context(|| format!("read infrastructure credential file {}", path.display()))?;
    let credentials: CredentialsToml = toml::from_str(&contents)
        .with_context(|| format!("parse infrastructure credential file {}", path.display()))?;
    let allow_policy_only = allow_policy_only || credentials.has_policy_fields();

    let ipv4_auto_base = match credentials.ipv4_auto_base {
        Some(ref value) => value.parse().context("parse ipv4_auto_base")?,
        None => DEFAULT_IPV4_AUTO_BASE,
    };
    let ipv4_prefix = credentials.ipv4_prefix.unwrap_or(DEFAULT_IPV4_PREFIX);
    if ipv4_prefix > 32 {
        bail!("ipv4_prefix exceeds 32");
    }
    let default_gateway = credentials
        .default_gateway
        .as_deref()
        .map(str::parse)
        .transpose()
        .context("parse default_gateway")?;
    let dns = match env_dns_servers() {
        Some(list) => list,
        None => match credentials.dns {
            Some(list) => list
                .into_iter()
                .map(|s| s.parse::<IpAddr>().context("parse dns address"))
                .collect::<Result<Vec<_>>>()?,
            None => default_dns_servers(),
        },
    };

    let policy = NetworkPolicy {
        iface: credentials.iface.filter(|s| !s.trim().is_empty()),
        power_save: credentials.power_save.unwrap_or(false),
        roam_interval_secs: credentials
            .roam_interval_secs
            .unwrap_or(DEFAULT_ROAM_INTERVAL_SECS),
        roam_rssi_threshold_dbm: credentials
            .roam_rssi_threshold_dbm
            .unwrap_or(DEFAULT_ROAM_RSSI_THRESHOLD_DBM),
        roam_hysteresis_dbm: credentials
            .roam_hysteresis_dbm
            .unwrap_or(DEFAULT_ROAM_HYSTERESIS_DBM),
        sta_retry_interval_secs: credentials
            .sta_retry_interval_secs
            .unwrap_or(DEFAULT_STA_RETRY_INTERVAL_SECS),
        fallback_ap_backend: credentials
            .fallback_ap_backend
            .filter(|s| !s.trim().is_empty()),
        ipv6_link_local: credentials.ipv6_link_local.filter(|s| !s.trim().is_empty()),
        ipv4_auto: credentials.ipv4_auto.unwrap_or(false),
        ipv4_auto_base,
        ipv4_prefix,
        default_gateway,
        dns,
        dhcp: credentials.dhcp.unwrap_or(false),
        resolv_conf: credentials.resolv_conf.filter(|s| !s.trim().is_empty()),
        wpa_conf: credentials.wpa_conf.filter(|s| !s.trim().is_empty()),
    };

    let has_legacy =
        credentials.ssid.is_some() || credentials.password.is_some() || credentials.psk.is_some();
    let networks = if credentials.networks.is_empty() {
        if !has_legacy && allow_policy_only {
            Vec::new()
        } else {
            vec![NetworkToml {
                ssid: credentials.ssid.ok_or_else(|| {
                    anyhow::anyhow!(
                        "infrastructure credential file {} has no network",
                        path.display()
                    )
                })?,
                password: credentials.password,
                psk: credentials.psk,
                security: credentials.security,
                priority: None,
                bssid: None,
                bgscan: None,
                default_gateway: None,
                ipv4_address: None,
                ipv4_netmask: None,
                ipv4_prefix: None,
                ipv4_auto: None,
                ipv6_address: None,
                ipv6_prefix: None,
                ipv6_gateway: None,
                dns: None,
                dhcp: None,
            }]
        }
    } else {
        if has_legacy {
            bail!(
                "infrastructure credential file {} mixes legacy and networks profiles",
                path.display()
            );
        }
        credentials.networks
    };

    let mut profiles = Vec::with_capacity(networks.len());
    let mut ssids = HashSet::new();
    for network in networks {
        if network.ssid.is_empty()
            || network.ssid.len() > 32
            || network.ssid.contains('\0')
            || !ssids.insert(network.ssid.clone())
        {
            bail!(
                "infrastructure credential file {} has an invalid or duplicate ssid",
                path.display()
            );
        }
        let security = match network.security.as_deref().unwrap_or("wpa2-psk") {
            "open" => InfrastructureSecurity::Open,
            "wpa2-psk" => InfrastructureSecurity::Wpa2Psk,
            "wpa3-sae" => InfrastructureSecurity::Wpa3Sae,
            _ => bail!(
                "infrastructure credential file {} has unsupported security",
                path.display()
            ),
        };
        let (password, psk_is_raw_hex) =
            validate_secret_and_security(security, network.password, network.psk, path)?;
        if network.ipv4_netmask.is_some() && network.ipv4_prefix.is_some() {
            bail!(
                "infrastructure credential file {} configures both ipv4_netmask and ipv4_prefix",
                path.display()
            );
        }
        let ipv4_address = network
            .ipv4_address
            .map(|value| value.parse())
            .transpose()
            .context("parse ipv4_address")?;
        let ipv4_prefix = match (network.ipv4_prefix, network.ipv4_netmask) {
            (Some(_), Some(_)) => bail!("ipv4_netmask and ipv4_prefix are mutually exclusive"),
            (Some(prefix), None) if prefix <= 32 => Some(prefix),
            (None, Some(mask)) => {
                Some(netmask_prefix(mask.parse().context("parse ipv4_netmask")?)?)
            }
            (Some(_), None) => bail!("ipv4_prefix exceeds 32"),
            (None, None) => None,
        };
        let ipv6_address = network
            .ipv6_address
            .map(|value| value.parse())
            .transpose()
            .context("parse ipv6_address")?;
        if network.ipv6_prefix.is_some_and(|prefix| prefix > 128) {
            bail!("ipv6_prefix exceeds 128");
        }
        let default_gateway = network
            .default_gateway
            .map(|value| value.parse())
            .transpose()
            .context("parse default_gateway")?;
        let ipv6_gateway = network
            .ipv6_gateway
            .map(|value| value.parse())
            .transpose()
            .context("parse ipv6_gateway")?;
        let bssid = network
            .bssid
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(parse_mac_str)
            .transpose()?;
        let net_dns = network
            .dns
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.parse::<IpAddr>().context("parse network dns address"))
            .collect::<Result<Vec<_>>>()?;
        profiles.push(InfrastructureProfile {
            ssid: network.ssid,
            password,
            psk_is_raw_hex,
            security,
            priority: network.priority,
            bssid,
            bgscan: network.bgscan,
            default_gateway,
            ipv4_address,
            ipv4_prefix,
            ipv4_auto: network.ipv4_auto,
            ipv6_address,
            ipv6_prefix: network.ipv6_prefix,
            ipv6_gateway,
            dns: net_dns,
            dhcp: network.dhcp,
        });
    }
    Ok(InfrastructureCredentials { profiles, policy })
}

/// Load the optional private infrastructure STA input.
///
/// A missing file is the ordinary no-upstream case. A present file must contain
/// a non-empty 802.11 SSID and WPA passphrase (unless `security = "open"`).
pub fn load_infrastructure_credentials(
    path: impl AsRef<Path>,
) -> Result<Option<InfrastructureCredentials>> {
    let path = path.as_ref();
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("read credential metadata {}", path.display()));
        }
    };
    if !metadata.is_file() {
        bail!(
            "infrastructure credential path {} is not a regular file",
            path.display()
        );
    }
    parse_toml_credentials(path, false).map(Some)
}

fn netmask_prefix(mask: Ipv4Addr) -> Result<u8> {
    let bits = u32::from(mask);
    let prefix = bits.leading_ones() as u8;
    if bits
        != if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        }
    {
        bail!("ipv4_netmask is not contiguous");
    }
    Ok(prefix)
}

fn strip_wpa_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn unquote_wpa(value: &str) -> String {
    let trimmed = value.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\'
                && let Some(next) = chars.next()
            {
                out.push(next);
            } else {
                out.push(ch);
            }
        }
        out
    } else {
        trimmed.to_owned()
    }
}

fn parse_wpa_ssid(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.starts_with('"') {
        let text = unquote_wpa(trimmed);
        (!text.is_empty() && text.len() <= 32).then_some(text)
    } else if !trimmed.is_empty()
        && trimmed.len() % 2 == 0
        && trimmed.len() <= 64
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let mut bytes = Vec::with_capacity(trimmed.len() / 2);
        for i in (0..trimmed.len()).step_by(2) {
            bytes.push(u8::from_str_radix(&trimmed[i..i + 2], 16).ok()?);
        }
        String::from_utf8(bytes).ok().filter(|s| !s.is_empty())
    } else {
        None
    }
}

/// Parse STA `network={ ... }` blocks from a `wpa_supplicant.conf` file.
///
/// AP (`mode=2`), P2P GO (`mode=3`), and disabled (`disabled=1|2`) blocks are
/// skipped so imported STA profiles never accidentally start a stray P2P group.
pub fn parse_wpa_supplicant_conf(contents: &str) -> Vec<InfrastructureProfile> {
    let mut profiles = Vec::new();
    let mut seen_ssids = HashSet::new();
    let mut in_network = false;
    let mut ssid: Option<String> = None;
    let mut psk: Option<(String, bool)> = None;
    let mut security = InfrastructureSecurity::Wpa2Psk;
    let mut priority: Option<i32> = None;
    let mut bssid: Option<[u8; 6]> = None;
    let mut bgscan: Option<String> = None;
    let mut mode: Option<i32> = None;
    let mut disabled: Option<i32> = None;

    let reset_block = |ssid: &mut Option<String>,
                       psk: &mut Option<(String, bool)>,
                       security: &mut InfrastructureSecurity,
                       priority: &mut Option<i32>,
                       bssid: &mut Option<[u8; 6]>,
                       bgscan: &mut Option<String>,
                       mode: &mut Option<i32>,
                       disabled: &mut Option<i32>| {
        *ssid = None;
        *psk = None;
        *security = InfrastructureSecurity::Wpa2Psk;
        *priority = None;
        *bssid = None;
        *bgscan = None;
        *mode = None;
        *disabled = None;
    };

    for raw_line in contents.lines() {
        let line = strip_wpa_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if !in_network {
            let compact: String = line.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            if compact.starts_with("network={") {
                in_network = true;
                reset_block(
                    &mut ssid,
                    &mut psk,
                    &mut security,
                    &mut priority,
                    &mut bssid,
                    &mut bgscan,
                    &mut mode,
                    &mut disabled,
                );
            }
            continue;
        }
        if line == "}" {
            in_network = false;
            let skip = mode.is_some_and(|m| m != 0) || matches!(disabled, Some(1) | Some(2));
            if !skip
                && let Some(ssid_val) = ssid.take()
                && seen_ssids.insert(ssid_val.clone())
            {
                let valid = match (security, psk.take()) {
                    (InfrastructureSecurity::Open, None) => Some((String::new(), false)),
                    (InfrastructureSecurity::Open, Some(_)) => None,
                    (InfrastructureSecurity::Wpa3Sae, Some((_, true))) => None,
                    (_, Some((secret, raw_hex))) => Some((secret, raw_hex)),
                    (_, None) => None,
                };
                if let Some((password, psk_is_raw_hex)) = valid {
                    profiles.push(InfrastructureProfile {
                        ssid: ssid_val,
                        password,
                        psk_is_raw_hex,
                        security,
                        priority,
                        bssid,
                        bgscan: bgscan.take(),
                        default_gateway: None,
                        ipv4_address: None,
                        ipv4_prefix: None,
                        ipv4_auto: None,
                        ipv6_address: None,
                        ipv6_prefix: None,
                        ipv6_gateway: None,
                        dns: Vec::new(),
                        dhcp: None,
                    });
                }
            }
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        match key {
            "ssid" => ssid = parse_wpa_ssid(val),
            "psk" => {
                if val.starts_with('"') {
                    let text = unquote_wpa(val);
                    if (8..=63).contains(&text.len()) && !text.contains('\0') {
                        psk = Some((text, false));
                    }
                } else if is_raw_hex_psk(val) {
                    psk = Some((val.to_ascii_lowercase(), true));
                }
            }
            "key_mgmt" => {
                let upper = val.to_ascii_uppercase();
                if upper.contains("NONE") {
                    security = InfrastructureSecurity::Open;
                } else if upper.contains("SAE") {
                    security = InfrastructureSecurity::Wpa3Sae;
                } else {
                    security = InfrastructureSecurity::Wpa2Psk;
                }
            }
            "priority" => priority = val.parse::<i32>().ok(),
            "bssid" => bssid = parse_mac_str(val).ok(),
            "bgscan" => bgscan = Some(unquote_wpa(val)),
            "mode" => mode = val.parse::<i32>().ok(),
            "disabled" => disabled = val.parse::<i32>().ok(),
            _ => {}
        }
    }
    profiles
}

/// Ordered TOML and `wpa_supplicant.conf` search candidates (zero `/etc/` reads;
/// falls back to `/z/c/initos/etc/...` so rootfs stays independent of host net config).
pub fn candidate_credentials_paths(iface: Option<&str>) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut toml_candidates = Vec::new();
    if let Some(val) = env::var_os("LMESH_NET_CONFIG").filter(|v| !v.is_empty()) {
        toml_candidates.push(PathBuf::from(val));
    }
    if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        let home = PathBuf::from(home);
        toml_candidates.push(home.join("net.toml"));
        toml_candidates.push(home.join("infra-sta.toml"));
        toml_candidates.push(home.join("etc").join("infra-sta.toml"));
    }
    toml_candidates.push(PathBuf::from("/home/net/net.toml"));
    toml_candidates.push(PathBuf::from(INFRA_STA_CREDENTIALS_PATH));
    toml_candidates.push(PathBuf::from("/z/c/initos/etc/lmesh/net.toml"));
    toml_candidates.push(PathBuf::from("/z/c/initos/etc/lmesh/infra-sta.toml"));

    let mut wpa_candidates = Vec::new();
    if let Some(val) = env::var_os("LMESH_WPA_CONF").filter(|v| !v.is_empty()) {
        wpa_candidates.push(PathBuf::from(val));
    }
    if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        let home = PathBuf::from(home);
        if let Some(iface) = iface.filter(|s| !s.is_empty() && !s.contains('/')) {
            wpa_candidates.push(home.join(format!("wpa_supplicant-{iface}.conf")));
        }
        wpa_candidates.push(home.join("wpa_supplicant.conf"));
        wpa_candidates.push(home.join("wpa-supplicant.conf"));
    }
    if let Some(iface) = iface.filter(|s| !s.is_empty() && !s.contains('/')) {
        wpa_candidates.push(PathBuf::from(format!(
            "/z/c/initos/etc/wpa_supplicant/wpa_supplicant-{iface}.conf"
        )));
    }
    wpa_candidates.push(PathBuf::from(
        "/z/c/initos/etc/wpa_supplicant/wpa_supplicant.conf",
    ));

    (toml_candidates, wpa_candidates)
}

/// Resolve the TOML and `wpa_supplicant.conf` paths for `lmesh`.
///
/// Order:
/// - TOML: `LMESH_NET_CONFIG` -> `$HOME/net.toml` ->
///   `$HOME/infra-sta.toml` -> `$HOME/etc/infra-sta.toml` -> `/home/net/net.toml` ->
///   `/home/admin/etc/lmesh/infra-sta.toml` -> `/z/c/initos/etc/lmesh/{net,infra-sta}.toml`.
/// - WPA conf: `LMESH_WPA_CONF` -> `$HOME/wpa_supplicant-<iface>.conf` -> `$HOME/wpa_supplicant.conf` ->
///   `$HOME/wpa-supplicant.conf` -> `/z/c/initos/etc/wpa_supplicant/wpa_supplicant-<iface>.conf` ->
///   `/z/c/initos/etc/wpa_supplicant/wpa_supplicant.conf`.
pub fn resolve_credentials_paths(iface: Option<&str>) -> (Option<PathBuf>, Option<PathBuf>) {
    let (toml_candidates, wpa_candidates) = candidate_credentials_paths(iface);
    let toml_path = toml_candidates.into_iter().find(|p| p.is_file());
    let wpa_path = wpa_candidates.into_iter().find(|p| p.is_file());
    (toml_path, wpa_path)
}

/// Load the fixed deployment path or `$HOME` override if present.
pub fn load_default_infrastructure_credentials() -> Result<Option<InfrastructureCredentials>> {
    let (toml_path, _) = resolve_credentials_paths(None);
    match toml_path {
        Some(path) => load_infrastructure_credentials(path),
        None => Ok(None),
    }
}

/// Load combined network configuration from TOML (`net.toml` / `infra-sta.toml`)
/// and fallback `wpa_supplicant.conf` STA profiles (TOML takes precedence on
/// duplicate SSIDs).
pub fn load_network_config(iface: Option<&str>) -> Result<Option<InfrastructureCredentials>> {
    let (toml_path, wpa_path) = resolve_credentials_paths(iface);
    let mut creds = match toml_path {
        Some(path) => Some(parse_toml_credentials(&path, true)?),
        None => None,
    };
    let wpa_path = if env::var_os("LMESH_WPA_CONF").is_some_and(|v| !v.is_empty()) {
        wpa_path
    } else if let Some(configured) = creds
        .as_ref()
        .and_then(|c| c.policy().wpa_conf.as_deref())
        .map(PathBuf::from)
        .filter(|p| p.is_file())
    {
        Some(configured)
    } else {
        wpa_path
    };
    if let Some(wpa_path) = wpa_path
        && let Ok(contents) = fs::read_to_string(&wpa_path)
    {
        let imported = parse_wpa_supplicant_conf(&contents);
        if !imported.is_empty() {
            match creds.as_mut() {
                Some(existing) => {
                    for profile in imported {
                        if existing.find_by_ssid(&profile.ssid).is_none() {
                            existing.profiles.push(profile);
                        }
                    }
                }
                None => {
                    creds = Some(InfrastructureCredentials {
                        profiles: imported,
                        policy: NetworkPolicy::default(),
                    });
                }
            }
        }
    }
    Ok(creds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write_credentials(path: &Path, contents: &str, mode: u32) {
        fs::write(path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        }
    }

    #[test]
    fn missing_credentials_are_optional() {
        let directory = tempfile::tempdir().unwrap();
        assert!(
            load_infrastructure_credentials(directory.path().join("missing"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn valid_credentials_are_redacted() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("infra.toml");
        write_credentials(
            &path,
            "ssid = \"upstream\"\npassword = \"correct-pass\"\n",
            0o600,
        );
        let credentials = load_infrastructure_credentials(&path).unwrap().unwrap();
        assert_eq!(credentials.ssid(), "upstream");
        assert_eq!(credentials.password(), "correct-pass");
        let status = credentials.redacted_status().to_string();
        assert!(status.contains("upstream"));
        assert!(!status.contains("correct-pass"));
    }

    #[test]
    fn credentials_do_not_require_a_specific_deployment_mode() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("infra.toml");
        write_credentials(
            &path,
            "ssid = \"upstream\"\npassword = \"correct-pass\"\n",
            0o644,
        );
        let credentials = load_infrastructure_credentials(&path).unwrap().unwrap();
        assert_eq!(credentials.ssid(), "upstream");
    }

    #[test]
    fn unknown_or_invalid_password_fields_are_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("infra.toml");
        write_credentials(
            &path,
            "ssid = \"upstream\"\npassword = \"short\"\nfuture_key = \"not-yet\"\n",
            0o600,
        );
        assert!(load_infrastructure_credentials(&path).is_err());
    }

    #[test]
    fn hostname_index_and_auto_ipv4_matching() {
        assert_eq!(host_index_from_hostname("host4"), Some(4));
        assert_eq!(host_index_from_hostname("host6.h.webinf.info"), Some(6));
        assert_eq!(host_index_from_hostname("host17"), Some(17));
        assert_eq!(host_index_from_hostname("HOST1025"), Some(1025));
        assert_eq!(host_index_from_hostname("host0"), None);
        assert_eq!(host_index_from_hostname("host65535"), None);
        assert_eq!(host_index_from_hostname("laptop"), None);

        assert_eq!(
            auto_ipv4_for_hostname("host4", Ipv4Addr::new(192, 168, 0, 0), 22),
            Some((Ipv4Addr::new(192, 168, 0, 4), 22))
        );
        assert_eq!(
            auto_ipv4_for_hostname("host17", Ipv4Addr::new(192, 168, 0, 0), 22),
            Some((Ipv4Addr::new(192, 168, 0, 17), 22))
        );
        assert_eq!(
            auto_ipv4_for_hostname("host6.h.webinf.info", Ipv4Addr::new(192, 168, 1, 0), 17),
            Some((Ipv4Addr::new(192, 168, 1, 6), 17))
        );
        assert_eq!(
            auto_ipv4_for_hostname("host4", Ipv4Addr::new(193, 168, 0, 0), 22),
            Some((Ipv4Addr::new(193, 168, 0, 4), 22))
        );
        // host255 in /24 would be the broadcast address -> rejected
        assert_eq!(
            auto_ipv4_for_hostname("host255", Ipv4Addr::new(192, 168, 0, 0), 24),
            None
        );
    }

    #[test]
    fn raw_psk_is_only_valid_for_wpa2() {
        let raw = "ab".repeat(32);
        let check = |security| {
            validate_secret_and_security(security, None, Some(raw.clone()), Path::new("net.toml"))
        };
        assert!(check(InfrastructureSecurity::Wpa2Psk).unwrap().1);
        assert!(check(InfrastructureSecurity::Wpa3Sae).is_err());
    }

    #[test]
    fn parses_wpa_supplicant_conf_networks_and_skips_p2p_blocks() {
        let hex_psk = "a1".repeat(32);
        let conf = format!(
            "\
ctrl_interface=/run/wpa_supplicant
update_config=1

network={{
    ssid=\"costin\"
    psk=\"test-passphrase-1\"
    priority=100
    bgscan=\"simple:60:-75:600\"
}}

network={{
    ssid=\"PeninsulaRobotics\"
    #psk=\"commented\"
    psk={hex_psk}
}}

network={{
    ssid=\"invalid-sae\"
    key_mgmt=SAE
    psk={hex_psk}
}}

network={{
    ssid=\"DIRECT-x6dmesh17\"
    mode=3
    psk=\"ignored-p2p-secret\"
}}
"
        );
        let parsed = parse_wpa_supplicant_conf(&conf);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].ssid(), "costin");
        assert!(!parsed[0].psk_is_raw_hex());
        assert_eq!(parsed[0].priority(), Some(100));
        assert_eq!(parsed[0].bgscan(), Some("simple:60:-75:600"));
        assert_eq!(parsed[1].ssid(), "PeninsulaRobotics");
        assert!(parsed[1].psk_is_raw_hex());
        assert_eq!(parsed[1].password(), hex_psk);
    }

    #[test]
    fn toml_policy_and_network_resolution() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("net.toml");
        write_credentials(
            &path,
            r#"
power_save = false
roam_interval_secs = 45
roam_rssi_threshold_dbm = -70
roam_hysteresis_dbm = 6
ipv4_auto = true
ipv4_auto_base = "192.168.0.0"
ipv4_prefix = 22
default_gateway = "192.168.1.254"
ipv6_link_local = "device_id"
dhcp = false

[[networks]]
ssid = "costin"
password = "secret-password"
priority = 100
"#,
            0o600,
        );
        let creds = load_infrastructure_credentials(&path).unwrap().unwrap();
        assert!(!creds.policy().power_save);
        assert_eq!(creds.policy().roam_interval_secs, 45);
        assert_eq!(creds.policy().roam_rssi_threshold_dbm, -70);
        assert_eq!(creds.policy().roam_hysteresis_dbm, 6);
        assert_eq!(creds.policy().ipv6_link_local.as_deref(), Some("device_id"));
        let profile = creds.find_by_ssid("costin").unwrap();
        assert_eq!(
            profile.resolve_ipv4(Some("host17"), creds.policy()),
            Some((Ipv4Addr::new(192, 168, 0, 17), 22))
        );
        assert_eq!(
            profile.resolve_ipv4_gateway(creds.policy()),
            Some(Ipv4Addr::new(192, 168, 1, 254))
        );
        assert_eq!(
            creds.policy().dns,
            vec![
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            ]
        );
    }

    #[test]
    fn explicit_empty_dns_and_no_etc_credential_paths() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("net.toml");
        write_credentials(&path, "dns = []\n", 0o600);
        let creds = load_infrastructure_credentials(&path).unwrap().unwrap();
        assert!(creds.policy().dns.is_empty());

        let (toml_paths, wpa_paths) = candidate_credentials_paths(Some("wlan0"));
        for p in toml_paths.iter().chain(wpa_paths.iter()) {
            assert!(
                !p.starts_with("/etc"),
                "unexpected /etc path in config search: {}",
                p.display()
            );
        }
        assert!(wpa_paths.contains(&PathBuf::from(
            "/z/c/initos/etc/wpa_supplicant/wpa_supplicant-wlan0.conf"
        )));
        assert!(wpa_paths.contains(&PathBuf::from(
            "/z/c/initos/etc/wpa_supplicant/wpa_supplicant.conf"
        )));
    }
}
