//! Host UART service component (`uart` = 211) and `uart://` CBOR-over-PPP
//! forwarding built on `uart-codec::host::UartPort`.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use mesh::seqpacket::{UnixSeqpacket, UnixSeqpacketListener};
use mesh::tagged::{NameOrTag, RecordKind, TaggedRecord};
use mesh::wire::{TaggedRecordHandler, response_error, response_ok, serve_cbor_session};
use serde_json::{Value, json};
use tokio::net::UnixListener;
use tracing::warn;
use uart_codec::host::{UartPort, list_ports};
use uart_codec::{PORT_NAN_REPORT, PORT_QUIC, SUPPORTED_BAUDS};

const COMPONENT_DISCOVERY: u32 = 6;
const METHOD_DISCOVERY_NODES: u32 = 9;
const COMPONENT_NAN: u32 = 46;
const METHOD_NAN_DISCOVER: u32 = 4;

/// Component ID assigned to the `uart` host service in `API.md`.
pub const COMPONENT_UART: u32 = 211;
const METHOD_LIST: u32 = 1;
const METHOD_STATUS: u32 = 2;
const METHOD_OPEN: u32 = 3;
const METHOD_CLOSE: u32 = 4;
const METHOD_WAKE: u32 = 5;
const METHOD_BAUD: u32 = 6;
const METHOD_RESET: u32 = 7;
const METHOD_LOGS: u32 = 8;

const FIELD_PORT: u32 = 1;
const FIELD_BAUD_OR_CLEAR: u32 = 2;
const FIELD_FROM: u32 = 3;

const MAX_RETAINED_LOGS: usize = 256;

struct ManagedPort {
    port: UartPort,
    baud: u32,
    logs: VecDeque<String>,
}

impl ManagedPort {
    fn push_log_bytes(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let lossy = String::from_utf8_lossy(bytes);
        for line in lossy.lines() {
            let trimmed = line.trim_end_matches('\r');
            if trimmed.is_empty() {
                continue;
            }
            if self.logs.len() >= MAX_RETAINED_LOGS {
                self.logs.pop_front();
            }
            self.logs.push_back(trimmed.to_owned());
        }
    }
}

/// Stateful host UART component and `uart://` CBOR forwarder.
pub struct UartService {
    default_port: Option<String>,
    default_baud: Option<u32>,
    ports: Mutex<HashMap<String, ManagedPort>>,
}

impl Default for UartService {
    fn default() -> Self {
        Self::new(None, None)
    }
}

impl UartService {
    pub fn new(default_port: Option<String>, default_baud: Option<u32>) -> Self {
        Self {
            default_port,
            default_baud,
            ports: Mutex::new(HashMap::new()),
        }
    }

    fn resolve_port_arg(&self, record: &TaggedRecord) -> Result<String> {
        if let Some(port) = env_str(record, "port", FIELD_PORT) {
            return Ok(port);
        }
        if let Some(default) = &self.default_port {
            return Ok(default.clone());
        }
        let guard = self.ports.lock().expect("uart service mutex poisoned");
        if guard.len() == 1
            && let Some(only) = guard.keys().next()
        {
            return Ok(only.clone());
        }
        bail!("missing required `port` serial path")
    }

    fn resolve_baud_arg(&self, record: &TaggedRecord) -> Result<Option<u32>> {
        if let Some(raw) = env_u64(record, "baud", FIELD_BAUD_OR_CLEAR)? {
            return u32::try_from(raw)
                .map(Some)
                .map_err(|_| anyhow::anyhow!("baud out of range: {raw}"));
        }
        Ok(self.default_baud)
    }

    fn open_or_get_blocking(&self, path: &str, baud: Option<u32>) -> Result<()> {
        let mut guard = self.ports.lock().expect("uart service mutex poisoned");
        if let Some(managed) = guard.get_mut(path) {
            if let Some(target_baud) = baud
                && target_baud != managed.baud
            {
                managed.port.set_baud(target_baud)?;
                managed.baud = target_baud;
            }
            return Ok(());
        }
        let port = UartPort::open_ensuring_baud(path, baud)
            .with_context(|| format!("open UART {path}"))?;
        let effective = baud.unwrap_or(uart_codec::host::DEFAULT_BAUD);
        guard.insert(
            path.to_owned(),
            ManagedPort {
                port,
                baud: effective,
                logs: VecDeque::new(),
            },
        );
        Ok(())
    }

    fn handle_uart_sync(&self, method: &str, record: &TaggedRecord) -> Result<Value> {
        match method {
            "list" => {
                let ports = list_ports().context("enumerate serial ports")?;
                let items = ports
                    .into_iter()
                    .map(|p| {
                        json!({
                            "path": p.path.display().to_string(),
                            "device": p.device.display().to_string(),
                        })
                    })
                    .collect::<Vec<_>>();
                Ok(json!({ "ports": items }))
            }
            "status" => {
                if env_str(record, "port", FIELD_PORT).is_none() && self.default_port.is_none() {
                    let guard = self.ports.lock().expect("uart service mutex poisoned");
                    let open = guard
                        .iter()
                        .map(|(path, m)| {
                            json!({
                                "port": path,
                                "baud": m.baud,
                                "logs": m.logs.len(),
                            })
                        })
                        .collect::<Vec<_>>();
                    return Ok(json!({
                        "default_port": self.default_port,
                        "open_ports": open,
                    }));
                }
                let path = self.resolve_port_arg(record)?;
                let guard = self.ports.lock().expect("uart service mutex poisoned");
                if let Some(managed) = guard.get(&path) {
                    let lines = managed.port.lines().ok();
                    return Ok(json!({
                        "port": path,
                        "open": true,
                        "baud": managed.baud,
                        "logs": managed.logs.len(),
                        "lines": lines.map(|l| json!({"dtr": l.dtr, "rts": l.rts, "cts": l.cts})),
                    }));
                }
                Ok(json!({
                    "port": path,
                    "open": false,
                    "default_baud": self.default_baud.unwrap_or(uart_codec::host::DEFAULT_BAUD),
                }))
            }
            "open" => {
                let path = self.resolve_port_arg(record)?;
                let baud = self.resolve_baud_arg(record)?;
                self.open_or_get_blocking(&path, baud)?;
                Ok(json!({
                    "port": path,
                    "baud": baud.unwrap_or(uart_codec::host::DEFAULT_BAUD),
                    "open": true,
                }))
            }
            "close" => {
                let path = self.resolve_port_arg(record)?;
                let removed = self
                    .ports
                    .lock()
                    .expect("uart service mutex poisoned")
                    .remove(&path)
                    .is_some();
                Ok(json!({ "port": path, "closed": removed }))
            }
            "wake" => {
                let path = self.resolve_port_arg(record)?;
                let baud = self.resolve_baud_arg(record)?;
                let mut guard = self.ports.lock().expect("uart service mutex poisoned");
                if let Some(managed) = guard.get_mut(&path) {
                    if let Some(target_baud) = baud
                        && target_baud != managed.baud
                    {
                        managed.port.set_baud(target_baud)?;
                        managed.baud = target_baud;
                    }
                    managed.port.wake_blocking()?;
                    return Ok(json!({ "port": path, "awake": true, "baud": managed.baud }));
                }
                drop(guard);
                let mut port = UartPort::open_ensuring_baud(&path, baud)?;
                port.wake_blocking()?;
                Ok(json!({
                    "port": path,
                    "awake": true,
                    "baud": baud.unwrap_or(uart_codec::host::DEFAULT_BAUD),
                }))
            }
            "baud" => {
                let path = self.resolve_port_arg(record)?;
                let target_raw = env_u64(record, "baud", FIELD_BAUD_OR_CLEAR)?
                    .context("missing required target `baud`")?;
                let target_baud = u32::try_from(target_raw)
                    .map_err(|_| anyhow::anyhow!("baud out of range: {target_raw}"))?;
                if !uart_codec::is_supported_baud(target_baud) {
                    bail!(
                        "unsupported UART baud {target_baud}; supported: {SUPPORTED_BAUDS:?}"
                    );
                }
                let from_baud = env_u64(record, "from", FIELD_FROM)?
                    .map(u32::try_from)
                    .transpose()
                    .map_err(|_| anyhow::anyhow!("`from` baud out of range"))?;
                let was_managed = {
                    let mut guard = self.ports.lock().expect("uart service mutex poisoned");
                    guard.remove(&path).is_some()
                };
                let candidates = match from_baud {
                    Some(from) => vec![from],
                    None => Vec::new(),
                };
                let (port, previous_baud) = UartPort::probe_and_set_baud(
                    &path,
                    target_baud,
                    &candidates,
                    from_baud.is_some(),
                )?;
                if was_managed {
                    self.ports.lock().expect("uart service mutex poisoned").insert(
                        path.clone(),
                        ManagedPort {
                            port,
                            baud: target_baud,
                            logs: VecDeque::new(),
                        },
                    );
                }
                Ok(json!({
                    "port": path,
                    "previous_baud": previous_baud,
                    "baud": target_baud,
                }))
            }
            "reset" => {
                let path = self.resolve_port_arg(record)?;
                let guard = self.ports.lock().expect("uart service mutex poisoned");
                if let Some(managed) = guard.get(&path) {
                    managed.port.reset_blocking()?;
                } else {
                    drop(guard);
                    let port = UartPort::open(&path, None)?;
                    port.reset_blocking()?;
                }
                Ok(json!({ "port": path, "reset": true }))
            }
            "logs" => {
                let path = self.resolve_port_arg(record)?;
                let clear = env_bool(record, "clear", FIELD_BAUD_OR_CLEAR).unwrap_or(false);
                let mut guard = self.ports.lock().expect("uart service mutex poisoned");
                if let Some(managed) = guard.get_mut(&path) {
                    let raw = managed.port.read_raw_nonblocking()?;
                    managed.push_log_bytes(&raw);
                    let lines: Vec<String> = if clear {
                        managed.logs.drain(..).collect()
                    } else {
                        managed.logs.iter().cloned().collect()
                    };
                    return Ok(json!({ "port": path, "lines": lines }));
                }
                Ok(json!({ "port": path, "lines": Vec::<String>::new(), "open": false }))
            }
            other => bail!("unsupported uart method {other:?}"),
        }
    }

    async fn collect_nan_discovery_on_port(
        self: &Arc<Self>,
        port_path: &str,
        baud: Option<u32>,
        record: &TaggedRecord,
    ) -> Result<TaggedRecord> {
        let req_id = record.id.clone().unwrap_or_else(|| json!(1));
        let duration_ms = env_u64(record, "duration_ms", 1)?
            .unwrap_or(2_000)
            .min(30_000);
        let active = env_bool(record, "active", 3).unwrap_or(true);
        let trigger_wire = if active {
            Some(mesh::cbor::encode_record(&TaggedRecord {
                component: NameOrTag::Tag(COMPONENT_NAN),
                method: NameOrTag::Tag(METHOD_NAN_DISCOVER),
                id: Some(json!(1)),
                ..Default::default()
            })?)
        } else {
            None
        };
        let svc = self.clone();
        let path = port_path.to_owned();
        let effective_baud = baud.or(self.default_baud);
        let raw_reports = tokio::task::spawn_blocking(move || -> Result<Vec<Vec<u8>>> {
            let dur = Duration::from_millis(duration_ms);
            let mut guard = svc.ports.lock().expect("uart service mutex poisoned");
            if let Some(managed) = guard.get_mut(&path) {
                if let Some(target_baud) = baud
                    && target_baud != managed.baud
                {
                    managed.port.set_baud(target_baud)?;
                    managed.baud = target_baud;
                }
                let trigger = trigger_wire.as_deref().map(|b| (PORT_QUIC, b));
                let (reports, logs) = managed
                    .port
                    .collect_port_reports_blocking(PORT_NAN_REPORT, trigger, dur)?;
                managed.push_log_bytes(&logs);
                return Ok(reports);
            }
            drop(guard);
            let mut port = UartPort::open_ensuring_baud(&path, effective_baud)?;
            let trigger = trigger_wire.as_deref().map(|b| (PORT_QUIC, b));
            let (reports, _logs) =
                port.collect_port_reports_blocking(PORT_NAN_REPORT, trigger, dur)?;
            Ok(reports)
        })
        .await??;

        let observations: Vec<Value> = raw_reports
            .iter()
            .filter_map(|raw| decode_nan_report_observation(raw))
            .collect();
        Ok(response_ok(
            req_id,
            json!({
                "port": port_path,
                "count": observations.len(),
                "observations": observations,
            }),
        ))
    }

    async fn exchange_on_port(
        self: &Arc<Self>,
        port_path: &str,
        baud: Option<u32>,
        mut record: TaggedRecord,
        timeout: Duration,
    ) -> Result<TaggedRecord> {
        if is_discovery_nodes_record(&record) {
            return self
                .collect_nan_discovery_on_port(port_path, baud, &record)
                .await;
        }
        let req_id = record.id.clone();
        record.to = None;
        let wire = mesh::cbor::encode_record(&record)?;
        let svc = self.clone();
        let path = port_path.to_owned();
        let effective_baud = baud.or(self.default_baud);
        let answer_bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
            let mut guard = svc.ports.lock().expect("uart service mutex poisoned");
            if let Some(managed) = guard.get_mut(&path) {
                if let Some(target_baud) = baud
                    && target_baud != managed.baud
                {
                    managed.port.set_baud(target_baud)?;
                    managed.baud = target_baud;
                }
                let (ans, logs) = managed
                    .port
                    .exchange_cbor_datagram_blocking(PORT_QUIC, &wire, timeout)?;
                managed.push_log_bytes(&logs);
                return Ok(ans);
            }
            drop(guard);
            let mut port = UartPort::open_ensuring_baud(&path, effective_baud)?;
            let (ans, _logs) =
                port.exchange_cbor_datagram_blocking(PORT_QUIC, &wire, timeout)?;
            Ok(ans)
        })
        .await??;
        let mut reply = mesh::cbor::decode_record(&answer_bytes)
            .context("decode CBOR answer from UART device")?;
        if reply.id.is_none() {
            reply.id = req_id;
        }
        Ok(reply)
    }
}

fn is_discovery_nodes_record(record: &TaggedRecord) -> bool {
    match (&record.component, &record.method) {
        (NameOrTag::Tag(COMPONENT_DISCOVERY), NameOrTag::Tag(METHOD_DISCOVERY_NODES)) => true,
        (NameOrTag::Name(c), NameOrTag::Name(m)) => {
            (c == "discovery" && m == "nodes") || (c.is_empty() && m == "discovery.nodes")
        }
        _ => false,
    }
}

/// Decode one `mod_nan` `Report` CBOR map emitted on [`PORT_NAN_REPORT`] (251) into a
/// `discovery.nodes`-compatible JSON observation object.
///
/// Matches `modules/mod_nan/API.md`:
/// - `1`: `kind` (`0` = DW0 summary skipped, `1..=4` = PUB/SUB/Follow-up/NOW Service Info)
/// - `6`: `peer` (6-byte MAC)
/// - `7`: `record` (original announce bytes)
/// - `8`: `rssi` (signed dBm)
/// - `11`: `via_now` (`true` -> `"now"`, `false` -> `"nan"`)
fn decode_nan_report_observation(raw: &[u8]) -> Option<Value> {
    use mesh::mesh_api::cbor::Decoder as ApiDecoder;
    let mut d = ApiDecoder::new(raw);
    let (major, count) = d.head()?;
    if major != 5 {
        return None;
    }
    let mut kind: Option<u64> = None;
    let mut peer: Option<[u8; 6]> = None;
    let mut record: Option<Vec<u8>> = None;
    let mut rssi: Option<i64> = None;
    let mut via_now = false;
    for _ in 0..count {
        let key = d.uint()?;
        match key {
            1 => kind = Some(d.uint()?),
            6 => peer = d.bytes_ref()?.try_into().ok(),
            7 => record = Some(d.bytes_ref()?.to_vec()),
            8 => rssi = Some(d.int()?),
            11 => via_now = d.boolean()?,
            _ => d.skip()?,
        }
    }
    let kind = kind?;
    if !(1..=4).contains(&kind) {
        return None;
    }
    let record = record.filter(|r| !r.is_empty())?;
    let hex_record: String = record.iter().map(|b| format!("{b:02x}")).collect();
    let bearer = if via_now || kind == 4 { "now" } else { "nan" };
    let mut obj = serde_json::Map::new();
    obj.insert("record".into(), json!(format!("hex:{hex_record}")));
    obj.insert("bearer".into(), json!(bearer));
    if let Some(mac) = peer {
        let mac_str = mac
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":");
        obj.insert("peer".into(), json!(mac_str));
    }
    if let Some(rssi_dbm) = rssi {
        obj.insert("rssi_dbm".into(), json!(rssi_dbm));
    }
    Some(Value::Object(obj))
}

fn is_uart_component(component: &NameOrTag) -> bool {
    matches!(component, NameOrTag::Name(n) if n == "uart")
        || matches!(component, NameOrTag::Tag(t) if *t == COMPONENT_UART)
}

fn uart_method_name(method: &NameOrTag) -> Option<&str> {
    match method {
        NameOrTag::Name(name) => Some(name.as_str()),
        NameOrTag::Tag(METHOD_LIST) => Some("list"),
        NameOrTag::Tag(METHOD_STATUS) => Some("status"),
        NameOrTag::Tag(METHOD_OPEN) => Some("open"),
        NameOrTag::Tag(METHOD_CLOSE) => Some("close"),
        NameOrTag::Tag(METHOD_WAKE) => Some("wake"),
        NameOrTag::Tag(METHOD_BAUD) => Some("baud"),
        NameOrTag::Tag(METHOD_RESET) => Some("reset"),
        NameOrTag::Tag(METHOD_LOGS) => Some("logs"),
        _ => None,
    }
}

fn env_value<'a>(record: &'a TaggedRecord, name: &str, tag: u32) -> Option<&'a Value> {
    record
        .env
        .get(&NameOrTag::Tag(tag))
        .or_else(|| record.env.get(&NameOrTag::Name(name.to_owned())))
}

fn env_str(record: &TaggedRecord, name: &str, tag: u32) -> Option<String> {
    env_value(record, name, tag)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn env_bool(record: &TaggedRecord, name: &str, tag: u32) -> Option<bool> {
    match env_value(record, name, tag)? {
        Value::Bool(b) => Some(*b),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

fn env_u64(record: &TaggedRecord, name: &str, tag: u32) -> Result<Option<u64>> {
    match env_value(record, name, tag) {
        None => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("expected unsigned integer for {name}"))
            .map(Some),
        Some(Value::String(s)) => s
            .trim()
            .parse::<u64>()
            .with_context(|| format!("expected unsigned integer for {name}, got {s:?}"))
            .map(Some),
        Some(other) => bail!("expected unsigned integer for {name}, got {other}"),
    }
}

/// Parse `uart:///dev/ttyACM0`, `uart:///dev/ttyACM0@921600`, or `/dev/ttyACM0`.
pub fn parse_uart_destination(destination: &str) -> Result<(String, Option<u32>)> {
    let trimmed = destination.trim();
    let rest = trimmed.strip_prefix("uart://").unwrap_or(trimmed);
    if !rest.starts_with('/') {
        bail!("UART destination must resolve to a serial device path: {destination:?}");
    }
    if let Some((path, raw_baud)) = rest.rsplit_once('@') {
        let baud = raw_baud
            .parse::<u32>()
            .with_context(|| format!("invalid baud suffix in {destination:?}"))?;
        if path.is_empty() {
            bail!("empty serial path in {destination:?}");
        }
        return Ok((path.to_owned(), Some(baud)));
    }
    Ok((rest.to_owned(), None))
}

/// Forward raw tagged-CBOR request bytes over UART (`uart:///dev/...[@baud]`
/// or `/dev/...[@baud]`) inside a `0x444d_0002` frame on `PORT_QUIC` and
/// return the raw decoded response envelope bytes.
pub async fn forward_raw_cbor_over_uart(
    destination: &str,
    wire: &[u8],
    default_baud: Option<u32>,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let (path, baud) = parse_uart_destination(destination)?;
    let effective_baud = baud.or(default_baud);
    let wire = wire.to_vec();
    tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
        let mut port = UartPort::open_ensuring_baud(&path, effective_baud)?;
        let (ans, _logs) = port.exchange_cbor_datagram_blocking(PORT_QUIC, &wire, timeout)?;
        Ok(ans)
    })
    .await?
}

#[async_trait]
impl TaggedRecordHandler for UartService {
    async fn handle_record(&self, record: TaggedRecord) -> Result<Option<TaggedRecord>> {
        if !is_uart_component(&record.component) {
            if let Some(default_port) = &self.default_port {
                let timeout = Duration::from_millis(record.timeout.unwrap_or(5_000));
                let mut forwarded = record.clone();
                let req_id = forwarded.id.clone();
                forwarded.to = None;
                let wire = mesh::cbor::encode_record(&forwarded)?;
                let answer_bytes =
                    forward_raw_cbor_over_uart(default_port, &wire, self.default_baud, timeout)
                        .await?;
                let mut reply = mesh::cbor::decode_record(&answer_bytes)?;
                if reply.id.is_none() {
                    reply.id = req_id;
                }
                return Ok(Some(reply));
            }
            bail!(
                "mesh-uart only handles `uart` component or directed `uart://` forwards (got {:?})",
                record.component
            );
        }

        let one_way = matches!(record.kind()?, RecordKind::Message);
        let id = record.id.clone().unwrap_or_else(|| json!(1));
        let method = uart_method_name(&record.method)
            .ok_or_else(|| anyhow::anyhow!("unknown uart method {:?}", record.method))?
            .to_owned();
        let outcome = self.handle_uart_sync(&method, &record);
        if one_way {
            return Ok(None);
        }
        Ok(Some(match outcome {
            Ok(result) => response_ok(id, result),
            Err(error) => response_error(id, json!({ "error": format!("{error:#}") })),
        }))
    }

    async fn forward_record(&self, record: TaggedRecord) -> Result<Option<TaggedRecord>> {
        let to = record
            .to
            .as_ref()
            .and_then(Value::as_str)
            .context("forwarded UART record requires string `to` destination")?
            .to_owned();
        let timeout = Duration::from_millis(record.timeout.unwrap_or(5_000));
        let mut forwarded = record;
        let req_id = forwarded.id.clone();
        forwarded.to = None;
        let wire = mesh::cbor::encode_record(&forwarded)?;
        let answer_bytes =
            forward_raw_cbor_over_uart(&to, &wire, self.default_baud, timeout).await?;
        let mut reply = mesh::cbor::decode_record(&answer_bytes)?;
        if reply.id.is_none() {
            reply.id = req_id;
        }
        Ok(Some(reply))
    }
}

/// Wrapper implementing [`TaggedRecordHandler`] for `Arc<UartService>` so
/// persistent managed ports are reused across default-port and `uart://` calls.
#[derive(Clone)]
pub struct SharedUartHandler(pub Arc<UartService>);

#[async_trait]
impl TaggedRecordHandler for SharedUartHandler {
    async fn handle_record(&self, record: TaggedRecord) -> Result<Option<TaggedRecord>> {
        if !is_uart_component(&record.component)
            && let Some(default_port) = &self.0.default_port
        {
            let timeout = Duration::from_millis(record.timeout.unwrap_or(5_000));
            return self
                .0
                .exchange_on_port(default_port, self.0.default_baud, record, timeout)
                .await
                .map(Some);
        }
        self.0.handle_record(record).await
    }

    async fn forward_record(&self, record: TaggedRecord) -> Result<Option<TaggedRecord>> {
        let to = record
            .to
            .as_ref()
            .and_then(Value::as_str)
            .context("forwarded UART record requires string `to` destination")?
            .to_owned();
        let (path, baud) = parse_uart_destination(&to)?;
        let timeout = Duration::from_millis(record.timeout.unwrap_or(5_000));
        self.0
            .exchange_on_port(&path, baud, record, timeout)
            .await
            .map(Some)
    }
}

/// Serve one `SOCK_SEQPACKET` connection cleanly, handling multiple records until EOF.
pub async fn serve_seqpacket_connection(
    connection: UnixSeqpacket,
    handler: Arc<UartService>,
) -> Result<()> {
    let shared = SharedUartHandler(handler);
    while let Some((record, fds)) = connection.recv_cbor_record().await? {
        if !fds.is_empty() {
            bail!("mesh-uart does not accept file descriptors over SOCK_SEQPACKET");
        }
        let one_way = matches!(record.kind()?, RecordKind::Message);
        let req_id = record.id.clone();
        let outcome = if record.to.is_some() {
            shared.forward_record(record).await
        } else {
            shared.handle_record(record).await
        };
        if one_way {
            continue;
        }
        let reply = match outcome {
            Ok(Some(resp)) => resp,
            Ok(None) => continue,
            Err(err) => {
                let Some(id) = req_id else {
                    continue;
                };
                response_error(id, json!({ "error": format!("{err:#}") }))
            }
        };
        connection.send_cbor_record(&reply, &[]).await?;
    }
    Ok(())
}

/// Accept loop for `.sock.cbor` `SOCK_SEQPACKET` listeners backed by [`UartService`].
pub async fn serve_seqpacket_listener(
    listener: UnixSeqpacketListener,
    handler: Arc<UartService>,
) -> Result<()> {
    loop {
        let conn = listener.accept().await?;
        let handler = handler.clone();
        tokio::spawn(async move {
            if let Err(error) = serve_seqpacket_connection(conn, handler).await {
                warn!(%error, "mesh_uart_seqpacket_connection_failed");
            }
        });
    }
}

/// Accept loop for `SOCK_STREAM` CBOR Unix listeners backed by [`UartService`].
pub async fn serve_stream_listener(
    listener: UnixListener,
    handler: Arc<UartService>,
) -> Result<()> {
    let shared = Arc::new(SharedUartHandler(handler));
    loop {
        let (mut stream, _) = listener.accept().await?;
        let shared = shared.clone();
        tokio::spawn(async move {
            if let Err(error) = serve_cbor_session(&mut stream, shared.as_ref()).await {
                warn!(%error, "mesh_uart_stream_connection_failed");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File};
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};

    #[test]
    fn parse_uart_destination_accepts_scheme_path_and_baud_suffix() {
        assert_eq!(
            parse_uart_destination("uart:///dev/ttyACM0").unwrap(),
            ("/dev/ttyACM0".to_owned(), None)
        );
        assert_eq!(
            parse_uart_destination("uart:///dev/serial/by-id/usb-x@921600").unwrap(),
            ("/dev/serial/by-id/usb-x".to_owned(), Some(921_600))
        );
        assert!(parse_uart_destination("udp://127.0.0.1:3339").is_err());
    }

    #[tokio::test]
    async fn uart_service_forwards_cbor_and_handles_uart_methods_over_pty() {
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
        let tty_path = fs::read_link(format!("/proc/self/fd/{}", slave.as_raw_fd()))
            .unwrap()
            .to_string_lossy()
            .into_owned();

        let peer = std::thread::spawn(move || {
            let mut reader = uart_codec::PortFrameReader::default();
            let mut buf = [0u8; 512];
            loop {
                let n = master.read(&mut buf).unwrap();
                assert!(n > 0);
                for ev in reader.feed(&buf[..n]) {
                    if let uart_codec::PortEvent::Record(uart_codec::PORT_QUIC, payload) = ev {
                        let req_bytes = uart_codec::unwrap_cbor_answer(&payload).unwrap();
                        let req = mesh::cbor::decode_record(req_bytes).unwrap();
                        let resp = response_ok(
                            req.id.unwrap(),
                            json!({
                                "component": req.component.text(),
                                "method": req.method.text(),
                            }),
                        );
                        let ans = uart_codec::wrap_cbor_request(
                            &mesh::cbor::encode_record(&resp).unwrap(),
                        );
                        master
                            .write_all(&uart_codec::encode_port_record(PORT_QUIC, &ans))
                            .unwrap();
                        return (master, slave);
                    }
                }
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("uart.sock.cbor");
        let listener = UnixSeqpacketListener::bind(&sock_path).unwrap();
        let service = Arc::new(UartService::new(Some(tty_path.clone()), None));
        let server_task = tokio::spawn(serve_seqpacket_listener(listener, service));

        // 1. Local `uart.list` method over SOCK_SEQPACKET
        let list_reply = mesh::rpc::call_seqpacket_record(
            &sock_path,
            &TaggedRecord {
                component: NameOrTag::Name("uart".to_owned()),
                method: NameOrTag::Name("list".to_owned()),
                id: Some(json!(1)),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert!(list_reply.result.unwrap().get("ports").is_some());

        // 2. Default-port transparent forwarding of non-`uart` component (`sys.status`)
        let fwd_reply = mesh::rpc::call_seqpacket_record(
            &sock_path,
            &TaggedRecord {
                component: NameOrTag::Name("sys".to_owned()),
                method: NameOrTag::Name("status".to_owned()),
                id: Some(json!(2)),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            fwd_reply.result,
            Some(json!({"component": "sys", "method": "status"}))
        );

        server_task.abort();
        let (_m, _s) = peer.join().unwrap();
    }

    #[tokio::test]
    async fn uart_service_collects_esp_now_nan_reports_for_discovery_nodes() {
        use std::fs::{self, File};
        use std::io::{Read, Write};
        use std::os::fd::{AsRawFd, FromRawFd};

        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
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
        let tty_path = fs::read_link(format!("/proc/self/fd/{}", slave.as_raw_fd()))
            .unwrap()
            .to_string_lossy()
            .into_owned();

        // Mock attached ESP32: waits for `nan.discover` (46.4) on PORT_QUIC, then emits one
        // NOW Service Info Report (kind=4) on PORT_NAN_REPORT (251).
        let peer = std::thread::spawn(move || {
            let mut reader = uart_codec::PortFrameReader::default();
            let mut buf = [0u8; 512];
            loop {
                let n = master.read(&mut buf).unwrap();
                assert!(n > 0);
                for ev in reader.feed(&buf[..n]) {
                    if let uart_codec::PortEvent::Record(PORT_QUIC, payload) = ev {
                        let req_bytes = uart_codec::unwrap_cbor_answer(&payload).unwrap();
                        let req = mesh::cbor::decode_record(req_bytes).unwrap();
                        assert_eq!(req.component, NameOrTag::Tag(COMPONENT_NAN));
                        assert_eq!(req.method, NameOrTag::Tag(METHOD_NAN_DISCOVER));

                        // Encode a mod_nan Report map `{1:4, 6:<mac>, 7:<record>, 8:-41, 11:true}`.
                        let mut rbuf = [0u8; 128];
                        let mut enc = mesh::mesh_api::cbor::Encoder::new(&mut rbuf);
                        enc.map(5).unwrap();
                        enc.uint(1).unwrap();
                        enc.uint(4).unwrap();
                        enc.uint(6).unwrap();
                        enc.bytes_value(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01])
                            .unwrap();
                        enc.uint(7).unwrap();
                        enc.bytes_value(&[0xde, 0xad, 0xbe, 0xef]).unwrap();
                        enc.uint(8).unwrap();
                        enc.int(-41).unwrap();
                        enc.uint(11).unwrap();
                        enc.boolean(true).unwrap();
                        let rlen = enc.len();
                        master
                            .write_all(&uart_codec::encode_port_record(
                                PORT_NAN_REPORT,
                                &rbuf[..rlen],
                            ))
                            .unwrap();
                        master.flush().unwrap();
                        std::thread::sleep(Duration::from_millis(120));
                        return (master, slave);
                    }
                }
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("uart.sock.cbor");
        let listener = UnixSeqpacketListener::bind(&sock_path).unwrap();
        let service = Arc::new(UartService::new(None, None));
        let server_task = tokio::spawn(serve_seqpacket_listener(listener, service));

        let reply = mesh::rpc::call_seqpacket_record(
            &sock_path,
            &TaggedRecord {
                component: NameOrTag::Tag(COMPONENT_DISCOVERY),
                method: NameOrTag::Tag(METHOD_DISCOVERY_NODES),
                id: Some(json!(5)),
                to: Some(json!(format!("uart://{tty_path}"))),
                env: [
                    (NameOrTag::Tag(1), json!(180)),
                    (NameOrTag::Tag(3), json!(true)),
                ]
                .into_iter()
                .collect(),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
        let res = reply.result.unwrap();
        assert_eq!(res["count"], json!(1));
        assert_eq!(res["observations"][0]["bearer"], json!("now"));
        assert_eq!(res["observations"][0]["peer"], json!("aa:bb:cc:dd:ee:01"));
        assert_eq!(res["observations"][0]["rssi_dbm"], json!(-41));
        assert_eq!(res["observations"][0]["record"], json!("hex:deadbeef"));

        server_task.abort();
        let (_m, _s) = peer.join().unwrap();
    }
}
