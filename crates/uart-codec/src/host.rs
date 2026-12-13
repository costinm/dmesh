//! Linux UART bearer: discovery of device nodes does not claim a port.

use crate::pool::{PooledDecoder, PooledFrame};
use crate::{
    PACKET_MARKER,
    codec::{DEFAULT_RECORD_MAX, Decoder, Encoder, UART_FLAG},
    decode_packet,
};
use frpc::link::{
    LinkInfo, LinkIngress, LinkMeta, LinkName, LinkSecurity, LinkTxOutcome, PacketLink, PeerAddr,
};
use frpc::pool::{DEFAULT_MAX_PAYLOAD, PacketPool, PoolPacket};
use std::{
    collections::BTreeSet,
    format,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
    string::{String, ToString},
    sync::{Arc, Mutex},
    time::Duration,
    vec::Vec,
};

const MAX_LOG_LINE: usize = 4096;
const UART_LOG_ENV: &str = "UART_CODEC_LOG";
/// Default line rate used by DMesh physical UART bearers when no override is supplied.
pub const DEFAULT_BAUD: u32 = 115_200;

/// Ordered probe candidate baud rates when scanning an unknown active UART speed.
pub const PROBE_BAUD_CANDIDATES: &[u32] = &[
    115_200,
    921_600,
    1_000_000,
    2_000_000,
    1_500_000,
    3_000_000,
    4_000_000,
    460_800,
    230_400,
];

/// Return whether sideband console text contains an ESP panic/reset/abort marker.
pub fn is_fatal_diagnostic(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    [
        "panic",
        "guru meditation",
        "assert failed",
        "backtrace",
        "abort()",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SidebandState {
    Text,
    AfterFlag,
    MarkedFrame,
}

struct SidebandText {
    state: SidebandState,
    line: Vec<u8>,
    overflow: bool,
}

impl SidebandText {
    fn new() -> Self {
        Self {
            state: SidebandState::Text,
            line: Vec::new(),
            overflow: false,
        }
    }

    fn reset(&mut self) {
        self.state = SidebandState::Text;
        self.line.clear();
        self.overflow = false;
    }

    /// Extract unframed boot/crash text without examining bytes inside a
    /// marked QUIC datagram. After a flag, the first raw byte is authoritative:
    /// `PACKET_MARKER` starts a frame; every other byte resumes sideband text.
    fn push(&mut self, bytes: &[u8], mut line: impl FnMut(String)) {
        for &byte in bytes {
            if byte == UART_FLAG {
                self.state = SidebandState::AfterFlag;
                self.line.clear();
                self.overflow = false;
                continue;
            }
            match self.state {
                SidebandState::AfterFlag if byte == PACKET_MARKER || byte >= 0x80 => {
                    self.state = SidebandState::MarkedFrame;
                    continue;
                }
                SidebandState::AfterFlag => self.state = SidebandState::Text,
                SidebandState::MarkedFrame => continue,
                SidebandState::Text => {}
            }
            match byte {
                b'\r' => {}
                b'\n' if !self.line.is_empty() => {
                    if self.overflow {
                        self.line
                            .extend_from_slice(b" [uart_log_truncated limit=4096]");
                    }
                    if let Ok(text) = String::from_utf8(core::mem::take(&mut self.line)) {
                        line(text);
                    }
                    self.overflow = false;
                }
                b'\n' => {}
                byte if byte.is_ascii_graphic() || byte == b' ' || byte == b'\t' => {
                    if self.overflow {
                        continue;
                    } else if self.line.len() < MAX_LOG_LINE {
                        self.line.push(byte);
                    } else {
                        self.overflow = true;
                    }
                }
                _ => {
                    self.line.clear();
                    self.overflow = false;
                }
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortInfo {
    /// Stable `/dev/serial/by-id` path when available, otherwise a tty path.
    pub path: PathBuf,
    pub device: PathBuf,
}

/// Enumerate candidate USB serial devices without opening or configuring any.
pub fn list_ports() -> io::Result<Vec<PortInfo>> {
    list_ports_under(Path::new("/dev"))
}

fn list_ports_under(dev: &Path) -> io::Result<Vec<PortInfo>> {
    let mut ports = Vec::new();
    let mut seen = BTreeSet::new();
    for directory in [dev.join("serial/by-id"), dev.to_path_buf()] {
        let Ok(entries) = fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if directory == dev && !name.starts_with("ttyUSB") && !name.starts_with("ttyACM") {
                continue;
            }
            let Ok(device) = path.canonicalize() else {
                continue;
            };
            if seen.insert(device.clone()) {
                ports.push(PortInfo { path, device });
            }
        }
    }
    Ok(ports)
}

/// Linux hotplug hint. Call `list_ports` after a change; no port is opened.
pub struct PortWatcher {
    fd: File,
}

impl PortWatcher {
    pub fn new() -> io::Result<Self> {
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { std::os::fd::FromRawFd::from_raw_fd(fd) };
        let watcher = Self { fd };
        for path in ["/dev", "/dev/serial/by-id"] {
            let path = std::ffi::CString::new(path).expect("literal path");
            unsafe {
                libc::inotify_add_watch(
                    watcher.fd.as_raw_fd(),
                    path.as_ptr(),
                    libc::IN_CREATE | libc::IN_DELETE | libc::IN_MOVED_TO | libc::IN_MOVED_FROM,
                )
            };
        }
        Ok(watcher)
    }

    pub fn changed(&self) -> io::Result<bool> {
        let mut events = [0u8; 4096];
        let read = unsafe {
            libc::read(
                self.fd.as_raw_fd(),
                events.as_mut_ptr().cast(),
                events.len(),
            )
        };
        if read > 0 {
            return Ok(true);
        }
        if read == 0 {
            return Ok(false);
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            Ok(false)
        } else {
            Err(error)
        }
    }

    /// Block the current thread until hotplug activity or `timeout`.
    ///
    /// Do not call this from a Tokio task; register the file descriptor with
    /// the runtime or run this method in `spawn_blocking`.
    pub fn wait_blocking(&self, timeout: Duration) -> io::Result<bool> {
        wait_fd(&self.fd, libc::POLLIN, timeout)?;
        self.changed()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UartRecord {
    /// One complete opaque QUIC-lite datagram, without the physical marker.
    Datagram(Vec<u8>),
    /// Boot/crash text observed outside normal service framing.
    Log(String),
}

fn framed_record(payload: &[u8]) -> Option<UartRecord> {
    if let Ok(packet) = decode_packet(payload) {
        Some(UartRecord::Datagram(packet.to_vec()))
    } else if payload.first().is_some_and(|byte| {
        matches!(
            *byte,
            fval::wire::op::TAGGED | fval::wire::op::MAP
        )
    }) {
        Some(UartRecord::Log(render_sideband_record(payload)))
    } else {
        None
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ModemLines {
    pub dtr: bool,
    pub rts: bool,
    pub cts: bool,
}

/// Explicit owner of one UART. Closing it releases `TIOCEXCL` and the advisory lock.
pub struct UartPort {
    file: Option<File>,
    path: PathBuf,
    decoder: Decoder,
    sideband: SidebandText,
}

impl Drop for UartPort {
    fn drop(&mut self) {
        if let Some(ref file) = self.file {
            unsafe {
                let _ = libc::ioctl(file.as_raw_fd(), libc::TIOCNXCL);
            }
        }
    }
}

impl UartPort {
    fn file_ref(&self) -> &File {
        self.file.as_ref().expect("UART port file handle open")
    }

    fn file_mut(&mut self) -> &mut File {
        self.file.as_mut().expect("UART port file handle open")
    }

    /// Borrow the underlying raw file descriptor while the port stays open.
    pub fn raw_fd(&self) -> std::os::fd::RawFd {
        self.file_ref().as_raw_fd()
    }

    pub fn open(path: impl AsRef<Path>, baud: Option<u32>) -> io::Result<Self> {
        let path = path.as_ref();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::ioctl(file.as_raw_fd(), libc::TIOCEXCL) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // A tty may retain its previous line coding after the last process
        // closes it. In particular, B0 left by a flasher silently disables a
        // subsequent default-baud session unless we restore the protocol's
        // physical UART default here. Native USB-JTAG ignores this setting.
        configure(&file, Some(baud.unwrap_or(DEFAULT_BAUD)))?;
        let mut port = Self {
            file: Some(file),
            path: path.to_path_buf(),
            decoder: Decoder::with_max(DEFAULT_RECORD_MAX),
            sideband: SidebandText::new(),
        };
        // Temporary opt-in laboratory handshake; never changes boot/NVS baud.
        if let Some(value) = std::env::var_os("UART_CODEC_NEGOTIATE_BAUD") {
            let rate = value
                .to_str()
                .and_then(|v| v.parse().ok())
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid negotiation baud")
                })?;
            port.negotiate_baud_blocking(rate)?;
        }
        Ok(port)
    }

    /// Open `path` ensuring physical UART speed matches `baud` when `baud` differs
    /// from the 115200 boot default: if an initial wake probe at `baud` gets no
    /// reply, check 115200 and perform the volatile `0xf9` baud exchange.
    pub fn open_ensuring_baud(path: impl AsRef<Path>, baud: Option<u32>) -> io::Result<Self> {
        let path = path.as_ref();
        let mut port = Self::open(path, baud)?;
        let Some(target) = baud.filter(|&rate| rate != DEFAULT_BAUD) else {
            return Ok(port);
        };
        if port.try_wake_blocking(Duration::from_millis(120))? {
            return Ok(port);
        }
        port.set_baud(DEFAULT_BAUD)?;
        std::thread::sleep(Duration::from_millis(5));
        if port.try_wake_blocking(Duration::from_millis(200))? {
            port.negotiate_baud_blocking(target)?;
            if !port.try_wake_blocking(Duration::from_millis(500))? {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "device acknowledged {target} on {} but did not wake at the new rate",
                        port.path.display()
                    ),
                ));
            }
        } else {
            port.set_baud(target)?;
        }
        Ok(port)
    }

    /// Ensure the peer on `path` is switched to `baud` when `baud` differs from
    /// 115200, releasing the temporary exclusive owner afterwards.
    pub fn ensure_baud(path: impl AsRef<Path>, baud: Option<u32>) -> io::Result<()> {
        if baud.is_some_and(|rate| rate != DEFAULT_BAUD) {
            let _ = Self::open_ensuring_baud(path, baud)?;
        }
        Ok(())
    }

    /// Probe active peer baud across `candidates` (or [`PROBE_BAUD_CANDIDATES`])
    /// and negotiate `target_baud`, returning `(open_port, previous_baud)`.
    pub fn probe_and_set_baud(
        path: impl AsRef<Path>,
        target_baud: u32,
        candidates: &[u32],
        from_explicit: bool,
    ) -> io::Result<(Self, u32)> {
        if !crate::is_supported_baud(target_baud) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported UART baud {target_baud}"),
            ));
        }
        let path = path.as_ref();
        let probe_list: &[u32] = if candidates.is_empty() {
            PROBE_BAUD_CANDIDATES
        } else {
            candidates
        };
        let mut port = Self::open(path, Some(probe_list[0]))?;
        let probe_window = if from_explicit {
            Duration::from_secs(3)
        } else {
            Duration::from_millis(220)
        };
        let mut active_baud = None;
        for (idx, &cand) in probe_list.iter().enumerate() {
            if idx > 0 {
                port.set_baud(cand)?;
                std::thread::sleep(Duration::from_millis(10));
            }
            if port.try_wake_blocking(probe_window)? {
                active_baud = Some(cand);
                break;
            }
        }
        let previous_baud = active_baud.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "no wake response on {} at any candidate baud ({probe_list:?}); pass --from OLD_BAUD or reset",
                    path.display()
                ),
            )
        })?;
        if previous_baud != target_baud {
            port.negotiate_baud_blocking(target_baud)?;
            if !port.try_wake_blocking(Duration::from_secs(2))? {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "device acknowledged {target_baud} on {} but did not wake at the new rate",
                        path.display()
                    ),
                ));
            }
        }
        Ok((port, previous_baud))
    }

    /// Exchange the shared UART rate-control record before creating a bearer.
    /// Sends at the current rate, waits for a matching ACK, then changes local
    /// line coding. C firmware drains that ACK before changing its own rate.
    /// Call while the port is quiescent: this consumes incoming records during
    /// negotiation. It is volatile and does not write the device's boot setting.
    /// On timeout the peer may already have switched; reset/reopen at a known
    /// rate before retrying. This is for a real UART, not native USB-JTAG.
    pub fn negotiate_baud_blocking(&mut self, baud: u32) -> io::Result<()> {
        let request = crate::BaudHandshake {
            acknowledged: false,
            baud,
        }
        .record()
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "unsupported negotiation baud")
        })?;
        let wire = crate::codec::encode_payload(&request, request.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "baud framing"))?;
        // Flush stale kernel RX bytes and prepend two flag delimiters so a waking
        // UART bridge or partial prior frame resynchronizes cleanly before 0xf9.
        let _ = unsafe { libc::tcflush(self.raw_fd(), libc::TCIFLUSH) };
        self.decoder.reset();
        self.sideband.reset();
        let mut framed = Vec::with_capacity(wire.len() + 2);
        framed.extend_from_slice(&[crate::codec::UART_FLAG, crate::codec::UART_FLAG]);
        framed.extend_from_slice(&wire);
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let expected = crate::BaudHandshake {
            acknowledged: true,
            baud,
        };
        let mut next_tx = std::time::Instant::now();
        let mut bytes = [0u8; 1024];
        while std::time::Instant::now() < deadline {
            if std::time::Instant::now() >= next_tx {
                self.write_all_blocking(&framed)?;
                next_tx = std::time::Instant::now() + Duration::from_millis(150);
            }
            wait_fd(self.file_ref(), libc::POLLIN, Duration::from_millis(20))?;
            match self.file_mut().read(&mut bytes) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "UART closed")),
                Ok(n) => {
                    let records = self
                        .decoder
                        .push(&bytes[..n])
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "baud ACK framing"))?;
                    if records
                        .iter()
                        .any(|r| crate::BaudHandshake::decode(r) == Some(expected))
                    {
                        configure(self.file_ref(), Some(baud))?;
                        std::thread::sleep(Duration::from_millis(10));
                        let _ = self.flush_input();
                        self.decoder = Decoder::with_max(DEFAULT_RECORD_MAX);
                        self.sideband.reset();
                        return Ok(());
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "baud ACK timeout; peer may have switched, reset before retry",
        ))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Convert the owned port into the Tokio bearer without clearing `TIOCEXCL`.
    pub fn into_tokio<P: PoolPacket + Send + 'static>(
        mut self,
        name: LinkName,
    ) -> io::Result<TokioUartBearer<P>> {
        let file = self.file.take().ok_or_else(|| {
            io::Error::new(io::ErrorKind::BrokenPipe, "UART port already consumed")
        })?;
        TokioUartBearer::new(file, name)
    }

    pub fn set_baud(&self, baud: u32) -> io::Result<()> {
        configure(self.file_ref(), Some(baud))
    }

    /// Discard pending kernel RX bytes and reset decoder state.
    pub fn flush_input(&mut self) -> io::Result<()> {
        let fd = self.raw_fd();
        if unsafe { libc::ioctl(fd, libc::TCFLSH, libc::TCIFLUSH) } < 0 {
            return Err(io::Error::last_os_error());
        }
        self.decoder.reset();
        self.sideband.reset();
        Ok(())
    }

    /// Non-blocking drain of all immediately readable bytes on the serial port.
    pub fn read_raw_nonblocking(&mut self) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match self.file_mut().read(&mut buf) {
                Ok(0) => return Ok(out),
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(out),
                Err(e) => return Err(e),
            }
        }
    }

    /// Poll briefly for read readiness (useful to avoid spin-loops in blocking tools).
    pub fn wait_readable_blocking(&self, timeout: Duration) -> io::Result<()> {
        wait_fd(self.file_ref(), libc::POLLIN, timeout)
    }

    /// Write all bytes to the serial port, waiting with `poll(2)` on backpressure.
    pub fn write_all_blocking(&mut self, mut data: &[u8]) -> io::Result<()> {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !data.is_empty() {
            match self.file_mut().write(data) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "UART closed")),
                Ok(n) => data = &data[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "UART write timed out",
                        ));
                    }
                    wait_fd(self.file_ref(), libc::POLLOUT, Duration::from_millis(100))?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Encode and write one PPP port record (`0x7e port escaped(payload) 0x7e`).
    pub fn write_port_record_blocking(&mut self, port: u32, payload: &[u8]) -> io::Result<()> {
        let wire = crate::encode_port_record(port, payload);
        self.write_all_blocking(&wire)
    }

    /// Send the tiny out-of-band wake record understood by sleepy Main without
    /// waiting for an ACK. Repeat for one second for light-sleep resync.
    pub fn send_wake_blocking(&mut self) -> io::Result<()> {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let repeat_until = std::time::Instant::now() + Duration::from_secs(1);
        loop {
            let mut encoder = crate::encode_wake()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
            let mut bytes = [0u8; 8];
            while !encoder.is_finished() {
                let used = encoder.write(&mut bytes);
                let mut written = 0;
                while written < used {
                    match self.file_mut().write(&bytes[written..used]) {
                        Ok(0) => {
                            return Err(io::Error::new(io::ErrorKind::WriteZero, "UART closed"));
                        }
                        Ok(count) => written += count,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            if std::time::Instant::now() >= deadline {
                                return Err(io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "UART wake write timed out",
                                ));
                            }
                            wait_fd(self.file_ref(), libc::POLLOUT, Duration::from_millis(100))?;
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
            if std::time::Instant::now() >= repeat_until {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }

    /// Probe whether the peer responds to an idempotent `PORT_WAKE` (`0xf8` -> `01`)
    /// within `timeout`. Fails immediately if a fatal diagnostic banner arrives.
    pub fn try_wake_blocking(&mut self, timeout: Duration) -> io::Result<bool> {
        let _ = self.flush_input();
        let mut reader = crate::PortFrameReader::default();
        let deadline = std::time::Instant::now() + timeout;
        let mut next = std::time::Instant::now();
        while std::time::Instant::now() < deadline {
            if std::time::Instant::now() >= next {
                self.write_all_blocking(&[crate::codec::UART_FLAG, crate::codec::UART_FLAG])?;
                self.write_port_record_blocking(crate::PORT_WAKE, &[])?;
                next = std::time::Instant::now() + Duration::from_millis(80);
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            wait_fd(
                self.file_ref(),
                libc::POLLIN,
                remaining.min(Duration::from_millis(10)),
            )?;
            let bytes = self.read_raw_nonblocking()?;
            for event in reader.feed(&bytes) {
                if event == crate::PortEvent::Record(crate::PORT_WAKE, alloc::vec![1]) {
                    return Ok(true);
                }
            }
            let text = reader.take_text();
            if !text.is_empty() {
                let text_lossy = String::from_utf8_lossy(&text);
                if is_fatal_diagnostic(&text_lossy) {
                    return Err(io::Error::new(
                        io::ErrorKind::Other,
                        format!("device reported a fatal diagnostic while waking: {text_lossy}"),
                    ));
                }
            }
        }
        Ok(false)
    }

    /// Repeatedly request `PORT_WAKE` until acknowledged or 12s elapses.
    pub fn wake_blocking(&mut self) -> io::Result<()> {
        if self.try_wake_blocking(Duration::from_secs(12))? {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "no awake acknowledgement from {}; check firmware and serial selection",
                self.path.display()
            ),
        ))
    }

    /// Exchange one `0x444d_0002` CBOR datagram request/response over PPP `port`.
    /// Returns `(response_cbor_bytes, captured_sideband_text)`.
    pub fn exchange_cbor_datagram_blocking(
        &mut self,
        port: u32,
        envelope: &[u8],
        timeout: Duration,
    ) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let wire_pkt = crate::wrap_cbor_request(envelope);
        let mut reader = crate::PortFrameReader::default();
        let mut logs = Vec::new();
        self.write_all_blocking(&[crate::codec::UART_FLAG, crate::codec::UART_FLAG])?;
        self.write_port_record_blocking(port, &wire_pkt)?;
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            wait_fd(
                self.file_ref(),
                libc::POLLIN,
                remaining.min(Duration::from_millis(20)),
            )?;
            let bytes = self.read_raw_nonblocking()?;
            let events = reader.feed(&bytes);
            let text = reader.take_text();
            if !text.is_empty() {
                let lossy = String::from_utf8_lossy(&text);
                if is_fatal_diagnostic(&lossy) {
                    return Err(io::Error::new(
                        io::ErrorKind::Other,
                        format!("device reported fatal diagnostic during UART request: {lossy}"),
                    ));
                }
                logs.extend_from_slice(&text);
            }
            for event in events {
                if let crate::PortEvent::Record(rx_port, payload) = event
                    && rx_port == port
                    && let Some(answer) = crate::unwrap_cbor_answer(&payload)
                {
                    return Ok((answer.to_vec(), logs));
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "timed out waiting for UART CBOR reply on {} port {}",
                self.path.display(),
                port
            ),
        ))
    }

    /// Collect raw PPP payloads emitted on `report_port` (for example [`crate::PORT_NAN_REPORT`])
    /// for `duration`, optionally sending an initial CBOR request envelope on `trigger_port`
    /// (for example `nan.discover` on [`crate::PORT_QUIC`]) before listening.
    pub fn collect_port_reports_blocking(
        &mut self,
        report_port: u32,
        trigger: Option<(u32, &[u8])>,
        duration: Duration,
    ) -> io::Result<(Vec<Vec<u8>>, Vec<u8>)> {
        let mut reader = crate::PortFrameReader::default();
        let mut reports = Vec::new();
        let mut logs = Vec::new();
        if let Some((trigger_port, envelope)) = trigger {
            let wire_pkt = crate::wrap_cbor_request(envelope);
            self.write_all_blocking(&[crate::codec::UART_FLAG, crate::codec::UART_FLAG])?;
            self.write_port_record_blocking(trigger_port, &wire_pkt)?;
        }
        let deadline = std::time::Instant::now() + duration;
        loop {
            let now = std::time::Instant::now();
            if now >= deadline {
                break;
            }
            let remaining = deadline.saturating_duration_since(now);
            wait_fd(
                self.file_ref(),
                libc::POLLIN,
                remaining.min(Duration::from_millis(20)),
            )?;
            let bytes = self.read_raw_nonblocking()?;
            if bytes.is_empty() {
                continue;
            }
            let events = reader.feed(&bytes);
            let text = reader.take_text();
            if !text.is_empty() {
                logs.extend_from_slice(&text);
            }
            for event in events {
                if let crate::PortEvent::Record(rx_port, payload) = event
                    && rx_port == report_port
                    && !payload.is_empty()
                {
                    reports.push(payload);
                }
            }
        }
        Ok((reports, logs))
    }

    pub fn lines(&self) -> io::Result<ModemLines> {
        let mut bits: libc::c_int = 0;
        if unsafe { libc::ioctl(self.raw_fd(), libc::TIOCMGET, &mut bits) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(ModemLines {
            dtr: bits & libc::TIOCM_DTR != 0,
            rts: bits & libc::TIOCM_RTS != 0,
            cts: bits & libc::TIOCM_CTS != 0,
        })
    }

    /// Set modem lines only on an explicitly owned port.
    pub fn set_lines(&self, dtr: Option<bool>, rts: Option<bool>) -> io::Result<()> {
        for (line, state) in [(libc::TIOCM_DTR, dtr), (libc::TIOCM_RTS, rts)] {
            if let Some(state) = state {
                let mut line = line;
                let command = if state {
                    libc::TIOCMBIS
                } else {
                    libc::TIOCMBIC
                };
                if unsafe { libc::ioctl(self.raw_fd(), command, &mut line) } < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        Ok(())
    }

    /// Pulse the physical reset line, sleeping the current thread for 120 ms.
    /// Do not call this from a Tokio task; use `spawn_blocking` when required.
    pub fn reset_blocking(&self) -> io::Result<()> {
        self.set_lines(Some(false), Some(false))?;
        self.set_lines(None, Some(true))?;
        std::thread::sleep(Duration::from_millis(120));
        self.set_lines(None, Some(false))
    }

    /// Discard bytes which predate a newly established logical session and
    /// reset all partial PPP and diagnostic-line state at the boundary.
    pub fn discard_input_blocking(&mut self, settle: Duration) -> io::Result<()> {
        let deadline = std::time::Instant::now() + settle;
        let mut bytes = [0u8; 1024];
        while std::time::Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            wait_fd(
                self.file_ref(),
                libc::POLLIN,
                remaining.min(Duration::from_millis(20)),
            )?;
            loop {
                match self.file_mut().read(&mut bytes) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) => return Err(error),
                }
            }
        }
        self.decoder = Decoder::with_max(DEFAULT_RECORD_MAX);
        self.sideband.reset();
        Ok(())
    }

    /// Encode and write one complete datagram, blocking for writability for up
    /// to two seconds. Do not call this from a Tokio task. A Tokio integration
    /// must use a nonblocking `PacketEgress` which retains the pool lease
    /// until quic-lite's ownership-bearing completion callback returns it.
    #[deprecated(note = "blocking copying path; register TokioUartBearer with QuicNode")]
    pub fn send_datagram_blocking(&mut self, packet: &[u8]) -> io::Result<()> {
        self.write_record(packet)
    }

    fn write_record(&mut self, packet: &[u8]) -> io::Result<()> {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut encoder = Encoder::new_prefixed(PACKET_MARKER, packet, DEFAULT_RECORD_MAX)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
        let mut bytes = [0u8; 256];
        while !encoder.is_finished() {
            let used = encoder.write(&mut bytes);
            let mut written = 0;
            while written < used {
                match self.file_mut().write(&bytes[written..used]) {
                    Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "UART closed")),
                    Ok(count) => written += count,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        if std::time::Instant::now() >= deadline {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "UART write timed out",
                            ));
                        }
                        wait_fd(self.file_ref(), libc::POLLOUT, Duration::from_millis(100))?;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(())
    }

    /// Read one batch of complete packets and text lines without storing a private queue.
    /// Block the current thread for at most `timeout` and return one read turn.
    /// Do not call this from a Tokio task; use `spawn_blocking` or an async UART
    /// receive adapter.
    #[deprecated(note = "blocking copying path; register TokioUartBearer with QuicNode")]
    pub fn receive_blocking(&mut self, timeout: Duration) -> io::Result<Vec<UartRecord>> {
        wait_fd(self.file_ref(), libc::POLLIN, timeout)?;
        let mut bytes = [0u8; 1024];
        let used = match self.file_mut().read(&mut bytes) {
            Ok(used) => used,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => 0,
            Err(error) => return Err(error),
        };
        let mut records = Vec::new();
        self.sideband
            .push(&bytes[..used], |line| records.push(UartRecord::Log(line)));
        for payload in self
            .decoder
            .push(&bytes[..used])
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?
        {
            if let Some(record) = framed_record(&payload) {
                records.push(record);
            }
        }
        Ok(records)
    }
}

struct PendingSend<P: PoolPacket> {
    packet: P,
    cursor: crate::codec::EncoderCursor,
}

enum WriteProgress {
    WouldBlock,
    Partial,
    Complete,
}

struct TokioUartTxState<P: PoolPacket> {
    active: Option<PendingSend<P>>,
}

struct TokioUartTx<P: PoolPacket> {
    state: Mutex<TokioUartTxState<P>>,
    fd: File,
    accepted: tokio::sync::Notify,
}

/// Tokio UART I/O owner backed directly by a [`PoolPacket`] pool.
/// It retains exactly one active egress submission and no packet FIFO.
///
/// This implementation currently owns one port. It may evolve into one
/// multi-peer UART bearer whose dynamic link table maps several open ports to
/// distinct `PeerAddr` values, matching UDP, ESP-NOW, BLE, and Android
/// USB bearer semantics without changing QUIC associations.
pub struct TokioUartBearer<P: PoolPacket> {
    info: LinkInfo,
    reader: Option<tokio::io::unix::AsyncFd<File>>,
    writer: Option<TokioUartWriter<P>>,
    tx: Arc<TokioUartTx<P>>,
    sideband: Option<Arc<dyn Fn(TokioUartReceive) + Send + Sync>>,
    log_file: Option<Arc<Mutex<File>>>,
    /// Dropped with the bearer, which ends the reader and writer tasks so the port is released.
    closed: tokio::sync::watch::Sender<()>,
}

/// Read half of a Tokio UART bearer. It owns incremental framing state and can
/// run independently from the writer task.
struct TokioUartReader<Pool: PacketPool> {
    fd: tokio::io::unix::AsyncFd<File>,
    rx_decoder: PooledDecoder<Pool>,
    sideband: SidebandText,
    log_file: Option<Arc<Mutex<File>>>,
}

/// Write half of a Tokio UART bearer. It waits for an accepted submission and
/// UART writability without preventing the read half from making progress.
struct TokioUartWriter<P: PoolPacket> {
    fd: tokio::io::unix::AsyncFd<File>,
    tx: Arc<TokioUartTx<P>>,
}

#[derive(Debug, Default)]
pub struct TokioUartReceive {
    pub logs: Vec<String>,
    /// Raw unmarked PPP sideband retained for callers that need crash bytes
    /// which are not valid UTF-8 lines. These are never QUIC packets.
    pub log_records: Vec<Vec<u8>>,
    pub pool_drops: usize,
}

impl<P: PoolPacket + Send + 'static> TokioUartBearer<P> {
    fn new(file: File, name: LinkName) -> io::Result<Self> {
        let write_file = file.try_clone()?;
        let continuation_file = write_file.try_clone()?;
        let tx = Arc::new(TokioUartTx {
            state: Mutex::new(TokioUartTxState { active: None }),
            fd: write_file,
            accepted: tokio::sync::Notify::new(),
        });
        let log_file = std::env::var_os(UART_LOG_ENV)
            .map(|path| OpenOptions::new().create(true).append(true).open(path))
            .transpose()?
            .map(|file| Arc::new(Mutex::new(file)));
        Ok(Self {
            info: LinkInfo {
                name,
                max_packet_size: DEFAULT_MAX_PAYLOAD,
                // PPP encoding is streamed into the device; it does not use
                // packet-pool headroom or tailroom for its variable expansion.
                prefix_required: 0,
                suffix_required: 0,
                security: LinkSecurity::LinkEncrypted,
                nominal_bitrate_bps: 0,
                local_mac: None,
            },
            reader: Some(tokio::io::unix::AsyncFd::new(file)?),
            writer: Some(TokioUartWriter {
                fd: tokio::io::unix::AsyncFd::new(continuation_file)?,
                tx: tx.clone(),
            }),
            tx,
            sideband: None,
            log_file,
            closed: tokio::sync::watch::channel(()).0,
        })
    }

    /// Receive boot/crash text and unmarked PPP records outside QUIC.
    /// The callback runs in the UART reader task and must return promptly.
    pub fn set_sideband_handler(
        &mut self,
        handler: impl Fn(TokioUartReceive) + Send + Sync + 'static,
    ) {
        self.sideband = Some(Arc::new(handler));
    }

    /// Attach the UART reader and writer Tokio tasks using `pool` and `ingress`.
    pub fn attach<Pool>(
        &mut self,
        pool: Pool,
        payload_offset: usize,
        ingress: Arc<dyn LinkIngress<P>>,
    ) -> io::Result<()>
    where
        Pool: PacketPool<Packet = P> + Clone + Send + Sync + 'static,
    {
        let reader_fd = self.reader.take().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "UART bearer is already attached",
            )
        })?;
        let writer = self.writer.take().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "UART bearer is already attached",
            )
        })?;
        let mut reader = TokioUartReader {
            fd: reader_fd,
            rx_decoder: PooledDecoder::new(pool),
            sideband: SidebandText::new(),
            log_file: self.log_file.clone(),
        };
        let sideband = self.sideband.clone();
        let mut reader_closed = self.closed.subscribe();
        let mut writer_closed = self.closed.subscribe();
        let reader_ingress = ingress.clone();
        tokio::spawn(async move {
            let peer = PeerAddr::new(1).expect("one is a valid UART peer address");
            loop {
                let received = tokio::select! {
                    // The sender is only ever dropped, never sent on.
                    _ = reader_closed.changed() => break,
                    received = reader.receive_into(
                        peer,
                        payload_offset,
                        0,
                        reader_ingress.as_ref(),
                    ) => received,
                };
                match received {
                    Ok(received) => {
                        if let Some(handler) = &sideband
                            && (!received.logs.is_empty()
                                || !received.log_records.is_empty()
                                || received.pool_drops != 0)
                        {
                            handler(received);
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        tokio::spawn(async move {
            loop {
                let ready = tokio::select! {
                    _ = writer_closed.changed() => break,
                    ready = writer.write_ready() => ready,
                };
                match ready {
                    Ok(true) => ingress.on_tx_ready(),
                    Ok(false) => {}
                    Err(_) => break,
                }
            }
        });
        Ok(())
    }
}

impl<P: PoolPacket> TokioUartWriter<P> {
    fn has_pending_send(&self) -> bool {
        self.tx.state.lock().unwrap().active.is_some()
    }

    fn try_write_pending(fd: &File, pending: &mut PendingSend<P>) -> io::Result<WriteProgress> {
        let payload = pending.packet.bytes();
        let before = pending.cursor;
        let mut advanced = before;
        let mut wire = [0u8; 256];
        let encoded = advanced.write(payload, &mut wire);
        if encoded == 0 {
            return Ok(WriteProgress::Complete);
        }
        let mut fd = fd;
        match fd.write(&wire[..encoded]) {
            Ok(0) => Err(io::Error::new(io::ErrorKind::WriteZero, "UART closed")),
            Ok(written) => {
                pending.cursor = before;
                let _ = pending.cursor.write(payload, &mut wire[..written]);
                if pending.cursor.is_finished() {
                    Ok(WriteProgress::Complete)
                } else {
                    Ok(WriteProgress::Partial)
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                Ok(WriteProgress::WouldBlock)
            }
            Err(error) => Err(error),
        }
    }

    /// Wait for an accepted packet and one writable readiness event, then
    /// advance the active frame once.
    ///
    /// An idle writer sleeps until `submit` performs the ownership handoff; it
    /// never polls for work. An incomplete frame remains the single active
    /// submission for the next call. `true` means completion returned its lease
    /// to quic-lite.
    async fn write_ready(&self) -> io::Result<bool> {
        if !self.has_pending_send() {
            let accepted = self.tx.accepted.notified();
            tokio::pin!(accepted);
            accepted.as_mut().enable();
            if !self.has_pending_send() {
                accepted.await;
            }
        }
        let mut ready = self.fd.writable().await?;
        let progress = {
            let mut tx = self.tx.state.lock().unwrap();
            let pending = tx
                .active
                .as_mut()
                .expect("UART writer wakes only for an active submission");
            Self::try_write_pending(self.fd.get_ref(), pending)
        };
        match progress {
            Ok(WriteProgress::Complete) => {
                let _pending = self
                    .tx
                    .state
                    .lock()
                    .unwrap()
                    .active
                    .take()
                    .expect("completed UART submission remains active");
                Ok(true)
            }
            Ok(WriteProgress::Partial) => Ok(false),
            Ok(WriteProgress::WouldBlock) => {
                ready.clear_ready();
                Ok(false)
            }
            Err(error) => {
                let _pending = self
                    .tx
                    .state
                    .lock()
                    .unwrap()
                    .active
                    .take()
                    .expect("failed UART submission remains active");
                Err(error)
            }
        }
    }
}

impl<Pool: PacketPool> TokioUartReader<Pool> {
    /// Read one Tokio readiness turn and deliver complete marked frames from
    /// pool leases. Unmarked PPP frames and console lines remain sideband.
    async fn receive_into(
        &mut self,
        peer_l2_address: PeerAddr,
        payload_offset: usize,
        received_at_us: u64,
        ingress: &dyn LinkIngress<Pool::Packet>,
    ) -> io::Result<TokioUartReceive> {
        let mut ready = self.fd.readable().await?;
        let mut bytes = [0u8; 1024];
        let mut fd = self.fd.get_ref();
        let used = match fd.read(&mut bytes) {
            Ok(used) => used,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                ready.clear_ready();
                0
            }
            Err(error) => return Err(error),
        };
        drop(ready);
        let mut result = TokioUartReceive::default();
        self.scan_async_text(&bytes[..used], &mut result.logs);
        self.rx_decoder
            .push(&bytes[..used], payload_offset, |frame| match frame {
                PooledFrame::Packet(packet) => {
                    ingress.on_packet(
                        LinkMeta {
                            peer: peer_l2_address,
                            received_at_us,
                            rssi_dbm: None,
                        },
                        packet,
                    );
                }
                PooledFrame::Log(bytes) => result.log_records.push(bytes),
                PooledFrame::PoolUnavailable => result.pool_drops += 1,
                PooledFrame::Wake => {}
            });
        if let Some(log_file) = &self.log_file {
            let mut log_file = log_file
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for line in &result.logs {
                log_file.write_all(line.as_bytes())?;
                log_file.write_all(b"\n")?;
            }
            for record in &result.log_records {
                log_file.write_all(render_sideband_record(record).as_bytes())?;
                log_file.write_all(b"\n")?;
            }
            log_file.flush()?;
        }
        Ok(result)
    }

    fn scan_async_text(&mut self, bytes: &[u8], logs: &mut Vec<String>) {
        self.sideband.push(bytes, |line| logs.push(line));
    }
}

/// Host-only presentation of structured CBOR sideband. Numeric tags are
/// preserved; malformed records fall back to text or hex, never disappear.
pub fn render_sideband_record(bytes: &[u8]) -> String {
    fn value(d: &mut fval::wire::Decoder<'_>, out: &mut String, depth: usize) -> Option<()> {
        use fval::wire::Token;
        use std::fmt::Write;
        if depth > 8 {
            return None;
        }
        match d.next().ok()? {
            Token::Uint(v) => write!(out, "{v}").ok()?,
            Token::Neg(v) => write!(out, "{v}").ok()?,
            Token::Bytes(b) => {
                write!(out, "{:?}", core::str::from_utf8(b).ok()?).ok()?;
            }
            t @ (Token::BeginList | Token::BeginSet | Token::BeginMap | Token::BeginTagged) => {
                let is_kv = matches!(t, Token::BeginMap | Token::BeginTagged);
                out.push(if is_kv { '{' } else { '[' });
                let mut i = 0usize;
                while !d.at_container_end() {
                    if i >= 128 {
                        return None;
                    }
                    if i != 0 {
                        out.push(' ');
                    }
                    i += 1;
                    value(d, out, depth + 1)?;
                    if is_kv {
                        out.push('=');
                        value(d, out, depth + 1)?;
                    }
                }
                out.push(if is_kv { '}' } else { ']' });
            }
            Token::Bool(false) => out.push_str("false"),
            Token::Bool(true) => out.push_str("true"),
            Token::None => out.push_str("null"),
            _ => return None,
        }
        Some(())
    }
    let mut decoder = fval::wire::Decoder::new(bytes);
    let mut out = String::new();
    if bytes.first().is_some_and(|byte| {
        matches!(
            *byte,
            fval::wire::op::TAGGED | fval::wire::op::MAP
        )
    }) && value(&mut decoder, &mut out, 0).is_some()
        && decoder.is_finished()
    {
        return out;
    }
    if let Ok(text) = core::str::from_utf8(bytes) {
        return String::from(text);
    }
    use std::fmt::Write;
    out.clear();
    out.push_str("cbor_invalid hex=");
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

impl<P: PoolPacket + Send + 'static> PacketLink<P> for TokioUartBearer<P> {
    fn info(&self) -> &LinkInfo {
        &self.info
    }

    fn send_packet(&mut self, _peer: PeerAddr, packet: P) -> Result<LinkTxOutcome, P> {
        let mut tx = self.tx.state.lock().unwrap();
        if tx.active.is_some() {
            return Err(packet);
        }
        tx.active = Some(PendingSend {
            packet,
            cursor: crate::codec::EncoderCursor::prefixed(PACKET_MARKER),
        });
        let progress = TokioUartWriter::try_write_pending(
            &self.tx.fd,
            tx.active
                .as_mut()
                .expect("accepted UART submission is active"),
        );
        if matches!(progress, Ok(WriteProgress::Complete) | Err(_)) {
            let _pending = tx
                .active
                .take()
                .expect("finished UART submission remains active");
            return Ok(if progress.is_ok() {
                LinkTxOutcome::Sent
            } else {
                LinkTxOutcome::Failed
            });
        }
        drop(tx);
        // The first write is deliberately synchronous and nonblocking. Wake
        // the task only when the kernel accepted a partial frame or reported
        // EAGAIN, so the common one-write packet path needs no task handoff.
        self.tx.accepted.notify_waiters();
        Ok(LinkTxOutcome::Sent)
    }
}

fn wait_fd(file: &File, events: libc::c_short, timeout: Duration) -> io::Result<()> {
    let mut fd = libc::pollfd {
        fd: file.as_raw_fd(),
        events,
        revents: 0,
    };
    let ready = unsafe { libc::poll(&mut fd, 1, timeout.as_millis().min(i32::MAX as u128) as i32) };
    if ready < 0 {
        return Err(io::Error::last_os_error());
    }
    if ready == 0 {
        return Ok(());
    }
    if fd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "UART disconnected",
        ));
    }
    Ok(())
}

fn configure(file: &File, baud: Option<u32>) -> io::Result<()> {
    let mut termios: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(file.as_raw_fd(), &mut termios) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let original = termios;
    unsafe { libc::cfmakeraw(&mut termios) };
    termios.c_cflag |= libc::CREAD | libc::CLOCAL;
    termios.c_cflag &= !libc::HUPCL;
    if let Some(baud) = baud {
        let speed = match baud {
            9_600 => libc::B9600,
            19_200 => libc::B19200,
            38_400 => libc::B38400,
            57_600 => libc::B57600,
            115_200 => libc::B115200,
            230_400 => libc::B230400,
            460_800 => libc::B460800,
            921_600 => libc::B921600,
            1_000_000 => libc::B1000000,
            1_152_000 => libc::B1152000,
            1_500_000 => libc::B1500000,
            2_000_000 => libc::B2000000,
            2_500_000 => libc::B2500000,
            3_000_000 => libc::B3000000,
            3_500_000 => libc::B3500000,
            4_000_000 => libc::B4000000,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unsupported UART baud",
                ));
            }
        };
        if unsafe { libc::cfsetispeed(&mut termios, speed) } != 0
            || unsafe { libc::cfsetospeed(&mut termios, speed) } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    if unsafe {
        libc::memcmp(
            (&original as *const libc::termios).cast(),
            (&termios as *const libc::termios).cast(),
            std::mem::size_of::<libc::termios>(),
        )
    } != 0
        && unsafe { libc::tcsetattr(file.as_raw_fd(), libc::TCSANOW, &termios) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn passive_frames_separate_structured_logs_from_quic() {
        use fval::wire::op;
        let log = [op::TAGGED, 1, 3, op::BREAK];
        assert_eq!(
            super::framed_record(&log),
            Some(super::UartRecord::Log("{1=3}".into()))
        );
        assert_eq!(
            super::framed_record(&[crate::PACKET_MARKER, 0x40, 1]),
            Some(super::UartRecord::Datagram(vec![0x40, 1]))
        );
        assert_eq!(super::framed_record(b"boot text"), None);
        assert!(
            matches!(super::framed_record(&[op::TAGGED, 1]), Some(super::UartRecord::Log(s)) if s.starts_with("cbor_invalid"))
        );
    }
    #[test]
    fn structured_sideband_preserves_numeric_tags_and_values() {
        use fval::wire::op;
        assert_eq!(
            super::render_sideband_record(&[
                op::TAGGED, 1, 0x87, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 2, 3, op::BREAK
            ]),
            "{1=\"example\" 2=3}"
        );
        assert_eq!(
            super::render_sideband_record(&[
                op::TAGGED, 7, op::TAGGED, 1, op::TRUE, 2, op::NONE, op::BREAK, op::BREAK
            ]),
            "{7={1=true 2=null}}"
        );
    }

    #[test]
    fn cbor_sideband_is_not_misidentified_as_console_text() {
        use fval::wire::op;
        let payload = [op::TAGGED, 1, 0x85, b'h', b'i', b'\n', b'h', b'i', op::BREAK];
        let wire = crate::codec::encode_payload(&payload, 128).unwrap();
        let mut decoder = super::SidebandText::new();
        let mut lines = Vec::new();
        for chunk in wire.chunks(3) {
            decoder.push(chunk, |line| lines.push(line));
        }
        decoder.push(b"boot text\n", |line| lines.push(line));
        assert_eq!(lines, vec!["boot text"]);
    }

    #[test]
    fn malformed_cbor_sideband_is_visible() {
        assert!(
            super::render_sideband_record(&[fval::wire::op::TAGGED, 1])
                .starts_with("cbor_invalid hex=")
        );
    }
    #[test]
    fn long_console_line_survives_fragmented_reads() {
        let expected = format!(
            "event=quic.progress {} quic_submission_failures=17",
            "counter=1234567890 ".repeat(90)
        );
        let wire = format!("{expected}\r\n");
        let mut decoder = super::SidebandText::new();
        let mut lines = Vec::new();
        for chunk in wire.as_bytes().chunks(37) {
            decoder.push(chunk, |line| lines.push(line));
        }
        assert_eq!(lines, vec![expected]);
    }

    #[test]
    fn oversized_console_line_keeps_prefix_and_reports_truncation_once() {
        let wire = format!(
            "{}\nnext complete line\n",
            "x".repeat(super::MAX_LOG_LINE + 1024)
        );
        let mut decoder = super::SidebandText::new();
        let mut lines = Vec::new();
        for chunk in wire.as_bytes().chunks(73) {
            decoder.push(chunk, |line| lines.push(line));
        }
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[0],
            format!(
                "{} [uart_log_truncated limit=4096]",
                "x".repeat(super::MAX_LOG_LINE)
            )
        );
        assert_eq!(lines[1], "next complete line");
    }

    #[test]
    fn marked_packet_after_oversized_text_does_not_leak_into_console() {
        let mut decoder = super::SidebandText::new();
        let mut lines = Vec::new();
        decoder.push(&vec![b'x'; super::MAX_LOG_LINE + 1], |line| {
            lines.push(line)
        });
        decoder.push(
            &[
                super::UART_FLAG,
                super::PACKET_MARKER,
                b'h',
                b'i',
                b'\n',
                super::UART_FLAG,
            ],
            |line| lines.push(line),
        );
        decoder.push(b"real console\n", |line| lines.push(line));
        assert_eq!(lines, vec!["real console"]);
    }
    use super::*;
    use std::format;
    use std::os::fd::FromRawFd;
    use std::vec;

    static NODE_POOL: frpc::pool::StaticPool<4, { frpc::pool::DEFAULT_SLOT_SIZE }> =
        frpc::pool::StaticPool::new();

    #[test]
    fn baud_negotiation_waits_for_matching_ack_then_changes_termios() {
        let mut master = 0;
        let mut slave = 0;
        assert_eq!(unsafe { libc::openpty(&mut master, &mut slave,
            std::ptr::null_mut(), std::ptr::null(), std::ptr::null()) }, 0);
        let mut master = unsafe { File::from_raw_fd(master) };
        let slave = unsafe { File::from_raw_fd(slave) };
        let path = fs::read_link(format!("/proc/self/fd/{}", slave.as_raw_fd())).unwrap();
        let mut port = UartPort::open(path, None).unwrap();
        let peer = std::thread::spawn(move || {
            let mut decoder = Decoder::with_max(64);
            let mut bytes = [0u8; 64];
            loop {
                let n = master.read(&mut bytes).unwrap();
                for record in decoder.push(&bytes[..n]).unwrap() {
                    let mut request = crate::BaudHandshake::decode(&record).unwrap();
                    assert_eq!(request.baud, 921600);
                    assert!(!request.acknowledged);
                    let mut termios: libc::termios = unsafe { std::mem::zeroed() };
                    assert_eq!(unsafe { libc::tcgetattr(slave.as_raw_fd(), &mut termios) }, 0);
                    assert_eq!(unsafe { libc::cfgetispeed(&termios) }, libc::B115200);
                    request.acknowledged = true;
                    let record = request.record().unwrap();
                    let wrong = crate::BaudHandshake { acknowledged: true, baud: 460800 }.record().unwrap();
                    master.write_all(&crate::codec::encode_payload(&wrong, 6).unwrap()).unwrap();
                    master.write_all(&crate::codec::encode_payload(&record, 6).unwrap()).unwrap();
                    return (master, slave);
                }
            }
        });
        port.negotiate_baud_blocking(921600).unwrap();
        let (_master, _slave) = peer.join().unwrap();
        let mut termios: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::tcgetattr(port.raw_fd(), &mut termios) }, 0);
        assert_eq!(unsafe { libc::cfgetispeed(&termios) }, libc::B921600);
    }

    #[test]
    fn baud_negotiation_supports_two_megabaud_over_pty() {
        let mut master = 0;
        let mut slave = 0;
        assert_eq!(unsafe { libc::openpty(&mut master, &mut slave,
            std::ptr::null_mut(), std::ptr::null(), std::ptr::null()) }, 0);
        let mut master = unsafe { File::from_raw_fd(master) };
        let slave = unsafe { File::from_raw_fd(slave) };
        let path = fs::read_link(format!("/proc/self/fd/{}", slave.as_raw_fd())).unwrap();
        let mut port = UartPort::open(path, None).unwrap();
        let peer = std::thread::spawn(move || {
            let mut decoder = Decoder::with_max(64);
            let mut bytes = [0u8; 64];
            loop {
                let n = master.read(&mut bytes).unwrap();
                for record in decoder.push(&bytes[..n]).unwrap() {
                    let mut request = crate::BaudHandshake::decode(&record).unwrap();
                    assert_eq!(request.baud, 2_000_000);
                    assert!(!request.acknowledged);
                    request.acknowledged = true;
                    let ack = request.record().unwrap();
                    master.write_all(&crate::codec::encode_payload(&ack, 6).unwrap()).unwrap();
                    return (master, slave);
                }
            }
        });
        port.negotiate_baud_blocking(2_000_000).unwrap();
        let (_m, _s) = peer.join().unwrap();
        let mut termios: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::tcgetattr(port.raw_fd(), &mut termios) }, 0);
        assert_eq!(unsafe { libc::cfgetispeed(&termios) }, libc::B2000000);
    }

    #[test]
    fn wake_train_resynchronizes_after_lost_trigger_bytes() {
        let mut master = 0;
        let mut slave = 0;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            },
            0
        );
        let mut master = unsafe { File::from_raw_fd(master) };
        let slave = unsafe { File::from_raw_fd(slave) };
        let path = fs::read_link(format!("/proc/self/fd/{}", slave.as_raw_fd())).unwrap();
        let mut port = UartPort::open(path, None).unwrap();
        port.send_wake_blocking().unwrap();
        let mut wire = [0u8; 512];
        let len = master.read(&mut wire).unwrap();
        assert!(len >= 6, "wake sender must retry complete records");
        let mut decoder = Decoder::with_max(8);
        let records = decoder.push(&wire[2..len]).unwrap();
        assert!(records.iter().any(|record| record == &[crate::WAKE_MARKER]));
        assert!(records.iter().all(|record| record == &[crate::WAKE_MARKER]));
    }

    #[test]
    fn open_without_baud_restores_protocol_default_from_b0() {
        let mut master = 0;
        let mut slave = 0;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            },
            0
        );
        let _master = unsafe { File::from_raw_fd(master) };
        let slave = unsafe { File::from_raw_fd(slave) };
        let mut termios: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::tcgetattr(slave.as_raw_fd(), &mut termios) },
            0
        );
        assert_eq!(unsafe { libc::cfsetispeed(&mut termios, libc::B0) }, 0);
        assert_eq!(unsafe { libc::cfsetospeed(&mut termios, libc::B0) }, 0);
        assert_eq!(
            unsafe { libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &termios) },
            0
        );

        let path = fs::read_link(format!("/proc/self/fd/{}", slave.as_raw_fd())).unwrap();
        let port = UartPort::open(&path, None).unwrap();
        let mut actual: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::tcgetattr(port.raw_fd(), &mut actual) },
            0
        );
        assert_eq!(unsafe { libc::cfgetispeed(&actual) }, libc::B115200);
        assert_eq!(unsafe { libc::cfgetospeed(&actual) }, libc::B115200);
    }

    #[test]
    fn enumeration_deduplicates_stable_names_without_opening() {
        let root = std::env::temp_dir().join(format!("uart-codec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("serial/by-id")).unwrap();
        fs::write(root.join("ttyACM0"), []).unwrap();
        std::os::unix::fs::symlink("../../ttyACM0", root.join("serial/by-id/device")).unwrap();
        let ports = list_ports_under(&root).unwrap();
        assert_eq!(ports.len(), 1);
        assert!(ports[0].path.ends_with("serial/by-id/device"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn pty_delivers_only_marked_frames_and_keeps_console_lines_outside_them() {
        let mut master = 0;
        let mut slave = 0;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            },
            0
        );
        let mut master = unsafe { File::from_raw_fd(master) };
        let slave = unsafe { File::from_raw_fd(slave) };
        let path = fs::read_link(format!("/proc/self/fd/{}", slave.as_raw_fd())).unwrap();
        let mut port = UartPort::open(&path, None).unwrap();
        drop(slave);
        let encoded = crate::codec::encode_payload(&[PACKET_MARKER, 1, 2], 128).unwrap();
        master.write_all(&encoded).unwrap();
        let records = port.receive_blocking(Duration::from_millis(100)).unwrap();
        assert!(records.contains(&UartRecord::Datagram(vec![1, 2])));
        let encoded = crate::codec::encode_payload(&[3, 4], 128).unwrap();
        master.write_all(&encoded).unwrap();
        let records = port.receive_blocking(Duration::from_millis(100)).unwrap();
        assert!(records.is_empty(), "unmarked PPP is not a QUIC datagram");
        master.write_all(b"boot line\n").unwrap();
        let records = port.receive_blocking(Duration::from_millis(100)).unwrap();
        assert!(records.contains(&UartRecord::Log(String::from("boot line"))));

        let encoded =
            crate::codec::encode_payload(&[PACKET_MARKER, b'f', b'a', b'k', b'e', b'\n', 1], 128)
                .unwrap();
        master.write_all(&encoded).unwrap();
        let records = port.receive_blocking(Duration::from_millis(100)).unwrap();
        assert_eq!(
            records,
            vec![UartRecord::Datagram(vec![b'f', b'a', b'k', b'e', b'\n', 1])]
        );
    }

    #[test]
    fn pty_blocking_egress_adds_uart_framing() {
        let mut master = 0;
        let mut slave = 0;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            },
            0
        );
        let mut master = unsafe { File::from_raw_fd(master) };
        let slave = unsafe { File::from_raw_fd(slave) };
        let path = fs::read_link(format!("/proc/self/fd/{}", slave.as_raw_fd())).unwrap();
        let mut port = UartPort::open(&path, None).unwrap();
        drop(slave);

        port.send_datagram_blocking(&[0x40, 1, 2]).unwrap();
        let mut wire = [0u8; 32];
        let used = master.read(&mut wire).unwrap();
        let mut decoder = Decoder::with_max(32);
        let records = decoder.push(&wire[..used]).unwrap();
        assert_eq!(decode_packet(&records[0]), Ok(&[0x40, 1, 2][..]));
    }

    #[tokio::test]
    async fn tokio_uart_is_registered_and_driven_only_by_quic_node() {
        let mut master = 0;
        let mut slave = 0;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            },
            0
        );
        let mut master = unsafe { File::from_raw_fd(master) };
        let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(
            unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0
        );
        let slave = unsafe { File::from_raw_fd(slave) };
        let path = fs::read_link(format!("/proc/self/fd/{}", slave.as_raw_fd())).unwrap();
        let port = UartPort::open(&path, None).unwrap();
        drop(slave);
        let mut bearer = port
            .into_tokio(LinkName::new("uart0").unwrap())
            .unwrap();
        struct NoopIngress;
        impl LinkIngress<frpc::pool::StaticPacketLease<'static, 4, { frpc::pool::DEFAULT_SLOT_SIZE }>>
            for NoopIngress
        {
            fn on_packet(
                &self,
                _meta: LinkMeta,
                _packet: frpc::pool::StaticPacketLease<'static, 4, { frpc::pool::DEFAULT_SLOT_SIZE }>,
            ) {
            }
        }
        bearer.attach(&NODE_POOL, 0, Arc::new(NoopIngress)).unwrap();
        let mut pkt = frpc::pool::PacketPool::alloc(&&NODE_POOL).unwrap();
        pkt.append(b"hello-uart").unwrap();
        assert_eq!(
            bearer.send_packet(PeerAddr::new(1).unwrap(), pkt).ok(),
            Some(LinkTxOutcome::Sent)
        );

        let mut wire = [0u8; 2048];
        // The normal short-frame path writes during submit; it must not rely
        // on scheduling the continuation task before bytes reach the device.
        let immediate = master.read(&mut wire).unwrap();
        assert_ne!(immediate, 0);
        let used = immediate;
        let mut decoder = Decoder::with_max(DEFAULT_MAX_PAYLOAD + 1);
        let records = decoder.push(&wire[..used]).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(decode_packet(&records[0]), Ok(b"hello-uart".as_slice()));
    }

    #[test]
    fn open_ensuring_baud_and_cbor_datagram_exchange_over_pty() {
        let (mut master, mut slave) = (0, 0);
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            },
            0
        );
        let mut master = unsafe { File::from_raw_fd(master) };
        let slave = unsafe { File::from_raw_fd(slave) };
        let path = fs::read_link(format!("/proc/self/fd/{}", slave.as_raw_fd())).unwrap();
        let peer = std::thread::spawn(move || {
            let mut r = crate::PortFrameReader::default();
            let mut buf = [0u8; 256];
            let mut wakes = 0usize;
            loop {
                let n = master.read(&mut buf).unwrap();
                assert!(n > 0);
                for ev in r.feed(&buf[..n]) {
                    match ev {
                        crate::PortEvent::Record(crate::PORT_WAKE, data) if data.is_empty() => {
                            wakes += 1;
                            if wakes >= 2 {
                                master
                                    .write_all(&crate::encode_port_record(crate::PORT_WAKE, &[1]))
                                    .unwrap();
                            }
                        }
                        crate::PortEvent::Record(crate::PORT_BAUD, payload) => {
                            assert_eq!(payload, [0, 0, 0x0e, 0x10, 0x00]); // 921_600
                            master
                                .write_all(&crate::encode_port_record(
                                    crate::PORT_BAUD,
                                    &[1, 0, 0x0e, 0x10, 0x00],
                                ))
                                .unwrap();
                        }
                        crate::PortEvent::Record(crate::PORT_QUIC, payload) => {
                            let req = crate::unwrap_cbor_answer(&payload).unwrap();
                            assert_eq!(req, [0xf4, 1, 2, 0xff]);
                            let ans = crate::long_packet(crate::VERSION_CBOR, &[2], &[1], &[0xf4, 4, 9, 0xff]);
                            master
                                .write_all(&crate::encode_port_record(crate::PORT_QUIC, &ans))
                                .unwrap();
                            return (master, slave);
                        }
                        _ => {}
                    }
                }
            }
        });
        let mut port = UartPort::open_ensuring_baud(&path, Some(921_600)).unwrap();
        let (answer, _logs) = port
            .exchange_cbor_datagram_blocking(crate::PORT_QUIC, &[0xf4, 1, 2, 0xff], Duration::from_secs(2))
            .unwrap();
        assert_eq!(answer, [0xf4, 4, 9, 0xff]);
        let (_m, _s) = peer.join().unwrap();
    }
}
