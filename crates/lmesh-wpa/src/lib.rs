//! Direct wpa_supplicant UDS control.
//!
//! Managed authenticated-STA control is deliberately separate from the
//! nl80211/raw-NAN bearer. This library is not used by raw-NAN or
//! open AP or STA mode - will be used to configure regular WPA STA.

use anyhow::{Context, Result, bail};
use std::fs;
use std::io::Read;
use std::os::unix::{fs::FileTypeExt, net::UnixDatagram};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// One P2P group observed from the supplicant event socket.  The interface is
/// deliberately reported rather than derived: wpa_supplicant creates the
/// group VIF and drivers choose its name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct P2pGroup {
    pub iface: String,
    pub role: P2pRole,
    pub frequency_mhz: Option<u32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum P2pRole {
    GroupOwner,
    Client,
}

/// Parsed output of `wpa_cli status`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WpaStaStatus {
    pub wpa_state: String,
    pub bssid: Option<[u8; 6]>,
    pub ssid: Option<String>,
    pub freq_mhz: Option<u32>,
    pub network_id: Option<u32>,
    pub key_mgmt: Option<String>,
}

/// Parsed output of `wpa_cli signal_poll`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WpaSignalPoll {
    pub rssi_dbm: Option<i32>,
    pub linkspeed_mbps: Option<i32>,
    pub noise_dbm: Option<i32>,
    pub frequency_mhz: Option<u32>,
}

/// One row from `wpa_cli scan_results`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WpaScanEntry {
    pub bssid: [u8; 6],
    pub frequency_mhz: u32,
    pub signal_dbm: i8,
    pub flags: String,
    pub ssid: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WpaSecurity {
    Open,
    Wpa2Psk,
    Wpa3Sae,
}

/// WPA pre-shared key. Deliberately does not implement `Debug` to prevent
/// accidental secret exposure in logs.
#[derive(Clone, Eq, PartialEq)]
pub enum WpaPsk {
    Passphrase(String),
    RawHex(String),
}

/// Full network profile for `WpaSupplicant::connect_profile`.
#[derive(Clone)]
pub struct WpaNetworkProfile {
    pub ssid: Vec<u8>,
    pub security: WpaSecurity,
    pub psk: Option<WpaPsk>,
    pub bssid: Option<[u8; 6]>,
    pub priority: Option<i32>,
    pub bgscan: Option<String>,
}

pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn parse_mac(value: &str) -> Option<[u8; 6]> {
    let mut parts = value.trim().split(':');
    let mut out = [0_u8; 6];
    for slot in &mut out {
        *slot = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

pub fn is_valid_raw_hex_psk(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn parse_wpa_status(text: &str) -> WpaStaStatus {
    let mut status = WpaStaStatus::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key.trim() {
            "wpa_state" => status.wpa_state = value.trim().to_owned(),
            "bssid" => status.bssid = parse_mac(value),
            "ssid" => status.ssid = Some(value.to_owned()),
            "freq" => status.freq_mhz = value.trim().parse::<u32>().ok().filter(|f| *f > 0),
            "id" => status.network_id = value.trim().parse::<u32>().ok(),
            "key_mgmt" => status.key_mgmt = Some(value.trim().to_owned()),
            _ => {}
        }
    }
    status
}

pub fn parse_signal_poll(text: &str) -> WpaSignalPoll {
    let mut poll = WpaSignalPoll::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "RSSI" => poll.rssi_dbm = value.parse::<i32>().ok(),
            "LINKSPEED" => poll.linkspeed_mbps = value.parse::<i32>().ok(),
            "NOISE" => poll.noise_dbm = value.parse::<i32>().ok(),
            "FREQUENCY" => poll.frequency_mhz = value.parse::<u32>().ok().filter(|f| *f > 0),
            _ => {}
        }
    }
    poll
}

pub fn parse_scan_results(text: &str) -> Vec<WpaScanEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() || trimmed.starts_with("bssid ") || trimmed.starts_with("bssid\t") {
            continue;
        }
        let mut cols = trimmed.splitn(5, '\t');
        let Some(bssid_str) = cols.next() else {
            continue;
        };
        let Some(freq_str) = cols.next() else {
            continue;
        };
        let Some(sig_str) = cols.next() else {
            continue;
        };
        let Some(flags_str) = cols.next() else {
            continue;
        };
        let ssid_str = cols.next().unwrap_or("");
        let Some(bssid) = parse_mac(bssid_str) else {
            continue;
        };
        let Ok(frequency_mhz) = freq_str.trim().parse::<u32>() else {
            continue;
        };
        let Ok(sig_i32) = sig_str.trim().parse::<i32>() else {
            continue;
        };
        out.push(WpaScanEntry {
            bssid,
            frequency_mhz,
            signal_dbm: sig_i32.clamp(i8::MIN as i32, i8::MAX as i32) as i8,
            flags: flags_str.to_owned(),
            ssid: ssid_str.to_owned(),
        });
    }
    out
}

/// Attached, service-owned WPA event socket. It must be separate from the
/// command socket because control replies and asynchronous P2P events can
/// otherwise race each other.
pub struct WpaEventMonitor {
    socket: UnixDatagram,
    local_path: PathBuf,
}

impl WpaEventMonitor {
    pub fn recv(&self, timeout: Duration) -> Result<String> {
        self.socket.set_read_timeout(Some(timeout)).ok();
        let mut response = vec![0u8; 8192];
        let len = self
            .socket
            .recv(&mut response)
            .context("receive WPA event")?;
        Ok(String::from_utf8_lossy(&response[..len]).trim().to_owned())
    }
}

impl Drop for WpaEventMonitor {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.local_path);
    }
}

#[derive(Clone, Debug)]
pub struct WpaClient {
    control: PathBuf,
}

impl WpaClient {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            control: path.into(),
        }
    }
    pub fn control_path(&self) -> &Path {
        &self.control
    }

    pub fn attach_events(&self, timeout: Duration) -> Result<WpaEventMonitor> {
        let local_path = std::env::temp_dir().join(format!(
            "dmesh-wpa-events-{}-{}",
            std::process::id(),
            unique_nonce()
        ));
        let socket = UnixDatagram::bind(&local_path).context("bind WPA event socket")?;
        socket
            .connect(&self.control)
            .with_context(|| format!("connect WPA control {}", self.control.display()))?;
        socket.set_read_timeout(Some(timeout)).ok();
        socket.send(b"ATTACH").context("attach WPA event socket")?;
        let mut response = [0u8; 64];
        let len = socket
            .recv(&mut response)
            .context("receive WPA ATTACH response")?;
        if String::from_utf8_lossy(&response[..len]).trim() != "OK" {
            let _ = fs::remove_file(&local_path);
            bail!("wpa_supplicant rejected ATTACH");
        }
        Ok(WpaEventMonitor { socket, local_path })
    }

    /// Send one direct UDS command and return the textual response.  The
    /// The caller owns the managed authenticated-STA command semantics.
    pub fn command(&self, command: &str, timeout: Duration) -> Result<String> {
        if command.trim().is_empty() {
            bail!("wpa command is empty");
        }
        let socket_path = std::env::temp_dir().join(format!(
            "dmesh-wpa-{}-{}",
            std::process::id(),
            unique_nonce()
        ));
        let socket =
            UnixDatagram::bind(&socket_path).context("bind temporary WPA control socket")?;
        socket.set_read_timeout(Some(timeout)).ok();
        socket
            .connect(&self.control)
            .with_context(|| format!("connect WPA control {}", self.control.display()))?;
        socket
            .send(command.as_bytes())
            .context("send WPA command")?;
        let mut response = vec![0u8; 8192];
        let len = socket.recv(&mut response).context("receive WPA response")?;
        let _ = fs::remove_file(&socket_path);
        Ok(String::from_utf8_lossy(&response[..len]).trim().to_owned())
    }
}

/// One foreground supplicant owned by the containing service.
///
/// The supplicant exposes its `wpa_ctrl` Unix datagram socket under
/// `control_dir` (for `lmesh`, `/run/mesh/lmesh/wpa/<iface>`) and uses a
/// runtime config file `<control_dir>/<iface>.conf` with `update_config=1` so
/// external socket clients (`wpa_cli`, `wpa_gui`, `wpa_cute`) can inspect,
/// scan, connect, and `SAVE_CONFIG` in tmpfs without touching persistent disk.
pub struct WpaSupplicant {
    child: Child,
    control: WpaClient,
    control_dir: PathBuf,
    iface: String,
    diagnostics: std::sync::Arc<std::sync::Mutex<String>>,
}

impl WpaSupplicant {
    pub fn start(iface: &str, control_dir: impl Into<PathBuf>, timeout: Duration) -> Result<Self> {
        if iface.is_empty() || iface.as_bytes().contains(&0) {
            bail!("invalid WPA interface name");
        }
        let control_dir = control_dir.into();
        fs::create_dir_all(&control_dir)
            .with_context(|| format!("create WPA control directory {}", control_dir.display()))?;
        terminate_service_owned_supplicants(&control_dir);
        let control_path = control_dir.join(iface);
        let _ = fs::remove_file(&control_path);
        let config_path = ensure_runtime_config(&control_dir, iface)?;
        match Self::spawn_and_wait(iface, &control_dir, &control_path, &config_path, timeout) {
            Ok(sup) => Ok(sup),
            Err(first_err) if is_config_parse_failure(&first_err.to_string()) => {
                let _ = write_clean_runtime_config(&control_dir, iface);
                Self::spawn_and_wait(iface, &control_dir, &control_path, &config_path, timeout)
            }
            Err(first_err) => Err(first_err),
        }
    }

    fn spawn_and_wait(
        iface: &str,
        control_dir: &Path,
        control_path: &Path,
        config_path: &Path,
        timeout: Duration,
    ) -> Result<Self> {
        let _ = fs::remove_file(control_path);
        let mut child = Command::new("wpa_supplicant")
            .args(["-Dnl80211", "-i", iface, "-c"])
            .arg(config_path)
            .arg("-C")
            .arg(control_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("spawn wpa_supplicant")?;
        let diagnostics = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        if let Some(stdout) = child.stdout.take() {
            drain_child_output(stdout, diagnostics.clone());
        }
        if let Some(stderr) = child.stderr.take() {
            drain_child_output(stderr, diagnostics.clone());
        }
        let control = WpaClient::new(control_path);
        let deadline = Instant::now() + timeout;
        while !control_path.exists() {
            if Instant::now() >= deadline {
                let mut child = child;
                let _ = child.kill();
                let status = child.wait().ok().and_then(|status| status.code());
                thread::sleep(Duration::from_millis(25));
                let detail = diagnostics.lock().ok().map(|text| redact_child_output(&text));
                bail!(
                    "timed out waiting for WPA control socket {} (status={status:?}, output={detail:?})",
                    control_path.display()
                );
            }
            thread::sleep(Duration::from_millis(25));
        }
        let response = match control.command("PING", timeout) {
            Ok(response) => response,
            Err(error) => {
                let mut child = child;
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(control_path);
                return Err(error).context("PING wpa_supplicant");
            }
        };
        if response != "PONG" {
            let mut child = child;
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(control_path);
            let detail = diagnostics.lock().ok().map(|text| redact_child_output(&text));
            bail!("wpa_supplicant PING returned {response:?} (output={detail:?})");
        }
        Ok(Self {
            child,
            control,
            control_dir: control_dir.to_path_buf(),
            iface: iface.to_owned(),
            diagnostics,
        })
    }

    pub fn connect_wpa2(&self, ssid: &[u8], passphrase: &str, timeout: Duration) -> Result<()> {
        let profile = WpaNetworkProfile {
            ssid: ssid.to_vec(),
            security: WpaSecurity::Wpa2Psk,
            psk: Some(WpaPsk::Passphrase(passphrase.to_owned())),
            bssid: None,
            priority: None,
            bgscan: None,
        };
        self.connect_profile(&profile, timeout).map(|_| ())
    }

    /// Connect to a WPA3-Personal SAE network.  SAE is deliberately separate
    /// from WPA2-PSK: PMF is required and callers get an explicit command
    /// failure instead of a security downgrade.
    pub fn connect_wpa3_sae(&self, ssid: &[u8], passphrase: &str, timeout: Duration) -> Result<()> {
        let profile = WpaNetworkProfile {
            ssid: ssid.to_vec(),
            security: WpaSecurity::Wpa3Sae,
            psk: Some(WpaPsk::Passphrase(passphrase.to_owned())),
            bssid: None,
            priority: None,
            bgscan: None,
        };
        self.connect_profile(&profile, timeout).map(|_| ())
    }

    /// Configure a station network profile (`Open`, `Wpa2Psk`, or `Wpa3Sae`)
    /// with optional passphrase or 64-hex raw PSK, BSSID hint, priority, and
    /// `bgscan`, select it, and wait until `wpa_state=COMPLETED`.
    pub fn connect_profile(&self, profile: &WpaNetworkProfile, timeout: Duration) -> Result<u32> {
        if profile.ssid.is_empty() || profile.ssid.len() > 32 {
            bail!("invalid WPA SSID length");
        }
        if let Some(bgscan) = &profile.bgscan
            && bgscan.contains(['\0', '\r', '\n'])
        {
            bail!("invalid bgscan value");
        }
        match (profile.security, &profile.psk) {
            (WpaSecurity::Open, Some(_)) => bail!("open network profile must not carry a PSK"),
            (WpaSecurity::Open, None) => {}
            (WpaSecurity::Wpa2Psk | WpaSecurity::Wpa3Sae, None) => {
                bail!("secured WPA profile requires a PSK or passphrase")
            }
            (_, Some(WpaPsk::Passphrase(passphrase))) => {
                if !(8..=63).contains(&passphrase.len()) || passphrase.contains('\0') {
                    bail!("invalid WPA passphrase length");
                }
            }
            (WpaSecurity::Wpa3Sae, Some(WpaPsk::RawHex(_))) => bail!("SAE requires a passphrase"),
            (_, Some(WpaPsk::RawHex(raw_hex))) => {
                if !is_valid_raw_hex_psk(raw_hex) {
                    bail!("invalid 64-hex raw WPA PSK");
                }
            }
        }
        let network = self
            .command_ok("ADD_NETWORK", timeout)
            .context("WPA ADD_NETWORK")?;
        let id = network.parse::<u32>().context("parse WPA network id")?;
        self.command_ok(
            &format!("SET_NETWORK {id} ssid {}", hex(&profile.ssid)),
            timeout,
        )
        .context("WPA SET_NETWORK ssid")?;
        match profile.security {
            WpaSecurity::Open => {
                self.command_ok(&format!("SET_NETWORK {id} key_mgmt NONE"), timeout)
                    .context("WPA SET_NETWORK key_mgmt NONE")?;
            }
            WpaSecurity::Wpa2Psk => {
                self.command_ok(&format!("SET_NETWORK {id} key_mgmt WPA-PSK"), timeout)
                    .context("WPA2 SET_NETWORK key_mgmt")?;
            }
            WpaSecurity::Wpa3Sae => {
                self.command_ok(&format!("SET_NETWORK {id} key_mgmt SAE"), timeout)
                    .context("WPA3 SET_NETWORK key_mgmt")?;
                self.command_ok(&format!("SET_NETWORK {id} ieee80211w 2"), timeout)
                    .context("WPA3 SET_NETWORK PMF")?;
                self.command_ok(&format!("SET_NETWORK {id} sae_pwe 2"), timeout)
                    .context("WPA3 SET_NETWORK SAE PWE")?;
            }
        }
        match &profile.psk {
            Some(WpaPsk::Passphrase(passphrase)) => {
                self.command_ok(
                    &format!("SET_NETWORK {id} psk \"{}\"", escape_wpa(passphrase)),
                    timeout,
                )
                .context("WPA SET_NETWORK credential")?;
            }
            Some(WpaPsk::RawHex(raw_hex)) => {
                self.command_ok(
                    &format!("SET_NETWORK {id} psk {}", raw_hex.to_ascii_lowercase()),
                    timeout,
                )
                .context("WPA SET_NETWORK raw PSK")?;
            }
            None => {}
        }
        if let Some(bssid) = profile.bssid {
            self.command_ok(
                &format!("SET_NETWORK {id} bssid {}", format_mac(bssid)),
                timeout,
            )
            .context("WPA SET_NETWORK bssid")?;
        }
        if let Some(priority) = profile.priority {
            self.command_ok(&format!("SET_NETWORK {id} priority {priority}"), timeout)
                .context("WPA SET_NETWORK priority")?;
        }
        if let Some(bgscan) = &profile.bgscan
            && !bgscan.is_empty()
        {
            self.command_ok(
                &format!("SET_NETWORK {id} bgscan \"{}\"", escape_wpa(bgscan)),
                timeout,
            )
            .context("WPA SET_NETWORK bgscan")?;
        }
        self.command_ok(&format!("SELECT_NETWORK {id}"), timeout)
            .context("WPA SELECT_NETWORK")?;
        let deadline = Instant::now() + timeout;
        loop {
            let status = self.status(Duration::from_secs(1)).context("WPA STATUS")?;
            if status.wpa_state == "COMPLETED" {
                return Ok(id);
            }
            if Instant::now() >= deadline {
                bail!("timed out waiting for WPA association");
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    pub fn status(&self, timeout: Duration) -> Result<WpaStaStatus> {
        let text = self.control.command("STATUS", timeout)?;
        Ok(parse_wpa_status(&text))
    }

    pub fn signal_poll(&self, timeout: Duration) -> Result<WpaSignalPoll> {
        let text = self.command_ok("SIGNAL_POLL", timeout)?;
        Ok(parse_signal_poll(&text))
    }

    pub fn scan(&self, timeout: Duration) -> Result<()> {
        let response = self.control.command("SCAN", timeout)?;
        if response == "OK" || response == "FAIL-BUSY" {
            return Ok(());
        }
        bail!("wpa_supplicant SCAN returned {response:?}");
    }

    pub fn scan_results(&self, timeout: Duration) -> Result<Vec<WpaScanEntry>> {
        let text = self.control.command("SCAN_RESULTS", timeout)?;
        Ok(parse_scan_results(&text))
    }

    pub fn select_network(&self, network_id: u32, timeout: Duration) -> Result<()> {
        self.command_ok(&format!("SELECT_NETWORK {network_id}"), timeout)
            .map(|_| ())
    }

    pub fn disconnect(&self, timeout: Duration) -> Result<()> {
        self.command_ok("DISCONNECT", timeout).map(|_| ())
    }

    pub fn reassociate(&self, timeout: Duration) -> Result<()> {
        self.command_ok("REASSOCIATE", timeout).map(|_| ())
    }

    pub fn clear_bssid_pin(&self, network_id: u32, timeout: Duration) -> Result<()> {
        self.command_ok(&format!("SET_NETWORK {network_id} bssid any"), timeout)
            .map(|_| ())
    }

    /// Steer the STA to `bssid`. Tries `ROAM <bssid>` first; if `ROAM` is
    /// rejected and `network_id` is known, falls back to `SET_NETWORK <id>
    /// bssid <bssid>` + `REASSOCIATE`, then clears the pin when `!pin`.
    pub fn roam_bssid(
        &self,
        bssid: [u8; 6],
        network_id: Option<u32>,
        pin: bool,
        timeout: Duration,
    ) -> Result<WpaStaStatus> {
        self.roam_with_previous_pin(bssid, network_id, pin, None, timeout)
    }

    /// Restore the previous network constraint if steering fails.
    pub fn roam_with_previous_pin(
        &self,
        bssid: [u8; 6],
        network_id: Option<u32>,
        pin: bool,
        previous: Option<[u8; 6]>,
        timeout: Duration,
    ) -> Result<WpaStaStatus> {
        let mac = format_mac(bssid);
        if pin && network_id.is_none() {
            bail!("pinning requires a network id");
        }
        let mut changed = None;
        let result = (|| {
            let mut set_pin = || -> Result<()> {
                let id = network_id.context("REASSOCIATE requires a network id")?;
                changed = Some(id);
                self.command_ok(&format!("SET_NETWORK {id} bssid {mac}"), timeout)?;
                Ok(())
            };
            if pin {
                set_pin()?;
            }
            if self.command_ok(&format!("ROAM {mac}"), timeout).is_err() {
                if !pin {
                    set_pin()?;
                }
                self.reassociate(timeout)?;
            }
            self.wait_for_bssid(bssid, timeout)
        })();
        if (!pin || result.is_err())
            && let Some(id) = changed
        {
            let restore = previous.map(format_mac).unwrap_or_else(|| "any".to_owned());
            self.command_ok(
                &format!("SET_NETWORK {id} bssid {restore}"),
                Duration::from_secs(2),
            )
            .context("undo roam BSSID pin")?;
        }
        result
    }

    fn wait_for_bssid(&self, bssid: [u8; 6], timeout: Duration) -> Result<WpaStaStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Ok(status) = self.status(Duration::from_secs(1))
                && status.wpa_state == "COMPLETED"
                && status.bssid == Some(bssid)
            {
                break Ok(status);
            }
            if Instant::now() >= deadline {
                break Err(anyhow::anyhow!(
                    "timed out waiting for roam to BSSID {}",
                    format_mac(bssid)
                ));
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    pub fn iface(&self) -> &str {
        &self.iface
    }

    pub fn connected_frequency(&self, timeout: Duration) -> Result<u32> {
        let status = self.control.command("STATUS", timeout)?;
        status
            .lines()
            .find_map(|line| line.strip_prefix("freq="))
            .and_then(|value| value.parse::<u32>().ok())
            .filter(|frequency| *frequency > 0)
            .ok_or_else(|| anyhow::anyhow!("wpa_supplicant STATUS has no associated frequency"))
    }

    /// Verify that the running binary accepts P2P control commands without
    /// starting a scan or creating a group. A build without CONFIG_P2P returns
    /// its real command failure here.
    pub fn p2p_capability(&self, timeout: Duration) -> Result<()> {
        self.command_ok("P2P_STOP_FIND", timeout).map(|_| ())
    }

    /// Register a Bonjour/DNS-SD local service. The caller supplies the exact
    /// wire-format query and RDATA generated by the shared raw P2P codec.
    pub fn p2p_service_add_bonjour(
        &self,
        query_hex: &str,
        rdata_hex: &str,
        timeout: Duration,
    ) -> Result<()> {
        validate_hex(query_hex, "P2P Bonjour query")?;
        validate_hex(rdata_hex, "P2P Bonjour RDATA")?;
        self.command_ok(
            &format!("P2P_SERVICE_ADD bonjour {query_hex} {rdata_hex}"),
            timeout,
        )
        .map(|_| ())
    }

    pub fn p2p_service_flush(&self, timeout: Duration) -> Result<()> {
        self.command_ok("P2P_SERVICE_FLUSH", timeout).map(|_| ())
    }

    /// Start a bounded P2P search after service-query registration. This is
    /// intentionally explicit: callers doing passive discovery never call it.
    pub fn p2p_find(&self, timeout_secs: u8, timeout: Duration) -> Result<()> {
        if timeout_secs == 0 || timeout_secs > 120 {
            bail!("P2P find timeout must be 1 through 120 seconds");
        }
        self.command_ok(&format!("P2P_FIND {timeout_secs}"), timeout)
            .map(|_| ())
    }

    pub fn p2p_stop_find(&self, timeout: Duration) -> Result<()> {
        self.command_ok("P2P_STOP_FIND", timeout).map(|_| ())
    }

    /// Create a retained fixed-identity P2P GO profile and wait for the group
    /// event. Credentials are sent only through the local control socket.
    pub fn p2p_start_fixed_go(
        &self,
        ssid: &[u8],
        passphrase: &str,
        frequency_mhz: u32,
        timeout: Duration,
    ) -> Result<P2pGroup> {
        if ssid.is_empty()
            || ssid.len() > 32
            || !(8..=63).contains(&passphrase.len())
            || passphrase.contains('\0')
            || frequency_mhz == 0
        {
            bail!("invalid fixed P2P GO profile");
        }
        let events = self.control.attach_events(timeout)?;
        let network = self.command_ok("ADD_NETWORK", timeout)?;
        let id = network.parse::<u32>().context("parse P2P network id")?;
        self.command_ok(&format!("SET_NETWORK {id} ssid {}", hex(ssid)), timeout)?;
        self.command_ok(&format!("SET_NETWORK {id} mode 3"), timeout)?;
        self.command_ok(&format!("SET_NETWORK {id} disabled 2"), timeout)?;
        self.command_ok(&format!("SET_NETWORK {id} key_mgmt WPA-PSK"), timeout)?;
        self.command_ok(
            &format!("SET_NETWORK {id} psk \"{}\"", escape_wpa(passphrase)),
            timeout,
        )?;
        self.command_ok(
            &format!("P2P_GROUP_ADD persistent={id} freq={frequency_mhz}"),
            timeout,
        )?;
        wait_for_p2p_group(&events, timeout)
    }

    /// Start a conventional infrastructure AP with WPA2-PSK. This is AP mode
    /// (`mode=2`), not a Wi-Fi Direct group; clients see an ordinary secured
    /// SSID and do not need P2P negotiation.
    pub fn start_wpa2_ap(
        &self,
        ssid: &[u8],
        passphrase: &str,
        frequency_mhz: u32,
        timeout: Duration,
    ) -> Result<()> {
        if ssid.is_empty()
            || ssid.len() > 32
            || !(8..=63).contains(&passphrase.len())
            || passphrase.contains('\0')
            || frequency_mhz == 0
        {
            bail!("invalid WPA2 AP profile");
        }
        let events = self.control.attach_events(timeout)?;
        let network = self.command_ok("ADD_NETWORK", timeout)?;
        let id = network.parse::<u32>().context("parse WPA2 AP network id")?;
        self.command_ok(&format!("SET_NETWORK {id} ssid {}", hex(ssid)), timeout)?;
        self.command_ok(&format!("SET_NETWORK {id} mode 2"), timeout)?;
        self.command_ok(&format!("SET_NETWORK {id} key_mgmt WPA-PSK"), timeout)?;
        self.command_ok(&format!("SET_NETWORK {id} proto RSN"), timeout)?;
        self.command_ok(&format!("SET_NETWORK {id} pairwise CCMP"), timeout)?;
        self.command_ok(&format!("SET_NETWORK {id} group CCMP"), timeout)?;
        self.command_ok(
            &format!("SET_NETWORK {id} psk \"{}\"", escape_wpa(passphrase)),
            timeout,
        )?;
        self.command_ok(
            &format!("SET_NETWORK {id} frequency {frequency_mhz}"),
            timeout,
        )?;
        self.command_ok(&format!("SELECT_NETWORK {id}"), timeout)?;
        wait_for_ap_enabled(&events, timeout)
    }

    pub fn p2p_group_remove(&self, iface: &str, timeout: Duration) -> Result<()> {
        if iface.is_empty() || iface.as_bytes().contains(&0) {
            bail!("invalid P2P group interface name");
        }
        self.command_ok(&format!("P2P_GROUP_REMOVE {iface}"), timeout)
            .map(|_| ())
    }

    fn command_ok(&self, command: &str, timeout: Duration) -> Result<String> {
        let response = self.control.command(command, timeout).map_err(|error| {
            // The command text can contain a PSK. Never render it here; the
            // caller adds a fixed, non-secret phase label instead.
            let output = self
                .diagnostics
                .lock()
                .ok()
                .map(|text| redact_child_output(&text))
                .filter(|text| !text.is_empty())
                .unwrap_or_else(|| "no child output".to_owned());
            anyhow::anyhow!("{error}; wpa_supplicant output={output:?}")
        })?;
        if response == "FAIL" {
            bail!("wpa_supplicant rejected command");
        }
        Ok(response)
    }
}

fn redact_child_output(value: &str) -> String {
    let mut safe = String::new();
    for line in value.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("psk")
            || lower.contains("password")
            || lower.contains("passphrase")
            || lower.contains("dik=")
            || lower.contains("invalid configuration line")
            || lower.contains("unknown global field")
        {
            continue;
        }
        if !safe.is_empty() {
            safe.push('\n');
        }
        safe.push_str(line);
    }
    safe
}

/// Previous lmesh releases could leave a P2P device child after the parent
/// process was restarted. Its socket names are driver-assigned (`p2p-dev-*`,
/// `p2p-*`), so clean every service-owned local control endpoint before
/// starting the next per-interface child. A failure is intentionally ignored:
/// stale filesystem entries are removed below and the new child still reports
/// its own real startup error.
fn is_config_parse_failure(message: &str) -> bool {
    message.contains("Failed to read or parse configuration")
}

fn terminate_service_owned_supplicants(control_dir: &Path) {
    let Ok(entries) = fs::read_dir(control_dir) else {
        return;
    };
    let mut sockets = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if fs::symlink_metadata(&path)
            .map(|metadata| metadata.file_type().is_socket())
            .unwrap_or(false)
        {
            let _ = WpaClient::new(&path).command("TERMINATE", Duration::from_secs(1));
            sockets.push(path);
        }
    }
    thread::sleep(Duration::from_millis(50));
    for path in sockets {
        let is_p2p = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("p2p-"));
        if !is_p2p {
            continue;
        }
        let alive = WpaClient::new(&path)
            .command("PING", Duration::from_millis(200))
            .is_ok_and(|reply| reply == "PONG");
        if !alive {
            let _ = fs::remove_file(&path);
        }
    }
}

fn wait_for_p2p_group(events: &WpaEventMonitor, timeout: Duration) -> Result<P2pGroup> {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!("timed out waiting for P2P-GROUP-STARTED");
        }
        let event = events.recv(remaining.min(Duration::from_secs(1)))?;
        if let Some(group) = parse_p2p_group_started(&event) {
            return Ok(group);
        }
        if event.contains("P2P-GROUP-FORMATION-FAILURE") || event.contains("P2P-GO-NEG-FAILURE") {
            bail!("P2P group formation failed: {event}");
        }
    }
}

fn wait_for_ap_enabled(events: &WpaEventMonitor, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| anyhow::anyhow!("timed out waiting for AP-ENABLED"))?;
        let event = events.recv(remaining)?;
        let event = event.trim_start_matches(|character: char| {
            character == '<' || character == '>' || character.is_ascii_digit()
        });
        if event.starts_with("AP-ENABLED") {
            return Ok(());
        }
        // Network-added/selected control events precede AP-ENABLED and are
        // expected while configuring a transient profile. Only an explicit
        // AP disable means the AP state machine rejected the profile.
        if event.starts_with("AP-DISABLED") {
            bail!("WPA2 AP setup failed: {event}");
        }
    }
}

fn parse_p2p_group_started(event: &str) -> Option<P2pGroup> {
    let event = event
        .strip_prefix('<')
        .and_then(|value| value.split_once('>').map(|(_, value)| value))
        .unwrap_or(event);
    let mut parts = event.split_ascii_whitespace();
    if parts.next()? != "P2P-GROUP-STARTED" {
        return None;
    }
    let iface = parts.next()?.to_owned();
    let role = match parts.next()? {
        "GO" => P2pRole::GroupOwner,
        "client" => P2pRole::Client,
        _ => return None,
    };
    let frequency_mhz = parts.find_map(|part| {
        part.strip_prefix("freq=")
            .and_then(|value| value.parse::<u32>().ok())
    });
    Some(P2pGroup {
        iface,
        role,
        frequency_mhz,
    })
}

fn validate_hex(value: &str, name: &str) -> Result<()> {
    if value.is_empty()
        || value.len() % 2 != 0
        || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        bail!("invalid {name}");
    }
    Ok(())
}

fn drain_child_output<R: Read + Send + 'static>(
    mut reader: R,
    diagnostics: std::sync::Arc<std::sync::Mutex<String>>,
) {
    thread::spawn(move || {
        let mut buffer = [0_u8; 512];
        while let Ok(read) = reader.read(&mut buffer) {
            if read == 0 {
                break;
            }
            if let Ok(mut text) = diagnostics.lock() {
                if text.len() < 4096 {
                    let available = 4096 - text.len();
                    text.push_str(
                        &String::from_utf8_lossy(&buffer[..read])
                            .chars()
                            .take(available)
                            .collect::<String>(),
                    );
                }
            }
        }
    });
}

impl Drop for WpaSupplicant {
    fn drop(&mut self) {
        let _ = self.control.command("TERMINATE", Duration::from_secs(1));
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(self.control_dir.join(&self.iface));
    }
}

fn write_clean_runtime_config(control_dir: &Path, iface: &str) -> Result<PathBuf> {
    let config_path = control_dir.join(format!("{iface}.conf"));
    let content = format!(
        "ctrl_interface={}\nupdate_config=1\n",
        control_dir.display()
    );
    fs::write(&config_path, content)
        .with_context(|| format!("write WPA runtime config {}", config_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600));
    }
    Ok(config_path)
}

fn ensure_runtime_config(control_dir: &Path, iface: &str) -> Result<PathBuf> {
    let config_path = control_dir.join(format!("{iface}.conf"));
    if !config_path.exists() {
        return write_clean_runtime_config(control_dir, iface);
    }
    Ok(config_path)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn escape_wpa(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn unique_nonce() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_diagnostics_omit_config_values() {
        let output = "Line 3: unknown global field 'dik=private'.\nLine 4: Invalid configuration line 'key=private'.\ndik=private\nFailed to parse configuration";
        assert_eq!(redact_child_output(output), "Failed to parse configuration");
    }

    #[test]
    fn detects_config_parse_failure_message() {
        assert!(is_config_parse_failure(
            "timed out waiting for WPA control socket /run/mesh/lmesh/wpa/wlan0 (status=Some(255), output=Some(\"Failed to read or parse configuration '/run/mesh/lmesh/wpa/wlan0.conf'.\"))"
        ));
        assert!(!is_config_parse_failure("wpa_supplicant PING timed out"));
    }

    #[test]
    fn failed_roam_restores_network_constraint() {
        let dir = std::env::temp_dir();
        let iface = format!("roam-test-{}", unique_nonce());
        let path = dir.join(&iface);
        let socket = UnixDatagram::bind(&path).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let server = thread::spawn(move || {
            let mut buf = [0; 512];
            let mut commands = Vec::new();
            loop {
                let (len, peer) = socket.recv_from(&mut buf).unwrap();
                let cmd = std::str::from_utf8(&buf[..len]).unwrap();
                let reply = if cmd.starts_with("ROAM ") || cmd == "REASSOCIATE" {
                    "FAIL"
                } else {
                    "OK"
                };
                socket
                    .send_to(reply.as_bytes(), peer.as_pathname().unwrap())
                    .unwrap();
                if cmd == "TERMINATE" {
                    return commands;
                }
                commands.push(cmd.to_string());
            }
        });
        let sup = WpaSupplicant {
            child: std::process::Command::new("true").spawn().unwrap(),
            control: WpaClient::new(path),
            control_dir: dir,
            iface,
            diagnostics: Default::default(),
        };
        let timeout = Duration::from_secs(1);
        assert!(sup.roam_bssid([1; 6], Some(7), true, timeout).is_err());
        assert!(
            sup.roam_with_previous_pin([2; 6], Some(7), false, Some([3; 6]), timeout)
                .is_err()
        );
        drop(sup);
        let commands = server.join().unwrap();
        assert_eq!(commands[3], "SET_NETWORK 7 bssid any");
        assert_eq!(commands[7], "SET_NETWORK 7 bssid 03:03:03:03:03:03");
    }

    #[test]
    fn parses_go_group_event_with_priority_prefix() {
        let group = parse_p2p_group_started(
            "<3>P2P-GROUP-STARTED p2p-wlan1-0 GO ssid=4449524543542d646d657368 freq=2437",
        )
        .expect("GO group event");
        assert_eq!(group.iface, "p2p-wlan1-0");
        assert_eq!(group.role, P2pRole::GroupOwner);
        assert_eq!(group.frequency_mhz, Some(2437));
    }

    #[test]
    fn parses_client_group_event_without_priority_prefix() {
        let group = parse_p2p_group_started("P2P-GROUP-STARTED p2p0 client freq=2437")
            .expect("client group event");
        assert_eq!(group.role, P2pRole::Client);
        assert_eq!(group.frequency_mhz, Some(2437));
    }

    #[test]
    fn rejects_malformed_service_hex() {
        assert!(validate_hex("0", "query").is_err());
        assert!(validate_hex("xz", "query").is_err());
        assert!(validate_hex("aabb", "query").is_ok());
    }

    #[test]
    fn parses_wpa_status_fields() {
        let status = parse_wpa_status(
            "bssid=60:e3:27:fb:80:47\nfreq=5220\nssid=costin\nid=0\nkey_mgmt=WPA2-PSK\nwpa_state=COMPLETED\n",
        );
        assert_eq!(status.wpa_state, "COMPLETED");
        assert_eq!(status.bssid, Some([0x60, 0xe3, 0x27, 0xfb, 0x80, 0x47]));
        assert_eq!(status.ssid.as_deref(), Some("costin"));
        assert_eq!(status.freq_mhz, Some(5220));
        assert_eq!(status.network_id, Some(0));
        assert_eq!(status.key_mgmt.as_deref(), Some("WPA2-PSK"));
    }

    #[test]
    fn parses_signal_poll_fields() {
        let poll = parse_signal_poll("RSSI=-56\nLINKSPEED=300\nNOISE=-92\nFREQUENCY=5220\n");
        assert_eq!(poll.rssi_dbm, Some(-56));
        assert_eq!(poll.linkspeed_mbps, Some(300));
        assert_eq!(poll.noise_dbm, Some(-92));
        assert_eq!(poll.frequency_mhz, Some(5220));
    }

    #[test]
    fn parses_scan_results_including_spaces_and_empty_ssid() {
        let text = "\
bssid / frequency / signal level / flags / ssid
60:e3:27:fb:80:47\t5220\t-56\t[WPA2-PSK-CCMP][ESS]\tcostin
50:d4:f7:fe:75:59\t5220\t-77\t[WPA2-PSK-CCMP][ESS]\tmy mesh ssid
aa:bb:cc:dd:ee:ff\t2437\t-81\t[ESS]\t
bad_line_ignored
";
        let entries = parse_scan_results(text);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].bssid, [0x60, 0xe3, 0x27, 0xfb, 0x80, 0x47]);
        assert_eq!(entries[0].frequency_mhz, 5220);
        assert_eq!(entries[0].signal_dbm, -56);
        assert_eq!(entries[0].ssid, "costin");
        assert_eq!(entries[1].ssid, "my mesh ssid");
        assert_eq!(entries[2].ssid, "");
    }

    #[test]
    fn validates_raw_hex_psk() {
        assert!(is_valid_raw_hex_psk(&"a1".repeat(32)));
        assert!(!is_valid_raw_hex_psk(&"a1".repeat(31)));
        assert!(!is_valid_raw_hex_psk(&"z1".repeat(32)));
    }
}
