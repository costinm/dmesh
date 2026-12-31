//! `discovery.nodes`: a correlated response header followed by a CBOR sequence
//! of original announcement records and unsigned receiver metadata, then FIN.
use fval::wire::{Decoder, Encoder, op};
use frpc::envelope as tagged;

pub const END: &[u8] = &[op::MAP, 0, 0, op::BREAK];
pub const MAX_DURATION_MS: u32 = 300_000;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    pub duration_ms: u32,
    pub retained: bool,
    pub active: bool,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            duration_ms: 5000,
            retained: true,
            active: true,
        }
    }
}
impl Options {
    pub fn decode(fields: Option<&[u8]>) -> Option<Self> {
        let mut options = Self::default();
        let Some(fields) = fields else {
            return Some(options);
        };
        let mut d = Decoder::new(fields);
        d.begin_tagged_or_map().ok()?;
        let mut seen = 0u8;
        while !d.at_container_end() {
            let key = d.uint().ok()?;
            if (1..=3).contains(&key) {
                let bit = 1 << key;
                if seen & bit != 0 {
                    return None;
                }
                seen |= bit;
            }
            match key {
                1 => {
                    options.duration_ms = u32::try_from(d.uint().ok()?).ok()?;
                    if options.duration_ms > MAX_DURATION_MS {
                        return None;
                    }
                }
                2 => options.retained = d.bool().ok()?,
                3 => options.active = d.bool().ok()?,
                _ => d.skip().ok()?,
            }
        }
        d.is_finished().then_some(options)
    }
}
pub fn header(id: u64, out: &mut [u8]) -> Option<usize> {
    tagged::encode_numeric_response(id, &[op::TAGGED, 1, 1, op::BREAK], out)
}
pub fn is_header(record: tagged::Record<'_>) -> bool {
    record.component.is_none()
        && record.cid.is_none()
        && record.method.is_none()
        && record.event.is_none()
        && matches!(
            record.result,
            Some(&[op::TAGGED, 1, 1, op::BREAK]) | Some(&[op::MAP, 1, 1, op::BREAK])
        )
        && record.error.is_none()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Direct = 0,
    Crawled = 1,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation<'a> {
    pub record: &'a [u8],
    pub peer: Option<[u8; 6]>,
    pub rssi_dbm: Option<i16>,
    pub channel: Option<u8>,
    /// Receiver-local monotonic microseconds; never compared across observers.
    pub received_us: Option<u64>,
    pub bearer: &'a str,
    /// Host UTC epoch milliseconds. Omitted by devices without a wall clock.
    pub last_seen_ms: Option<u64>,
    pub age_ms: Option<u64>,
    pub origin: Origin,
    pub retained: bool,
    /// Original observer identity hint for crawled observations.
    pub via: Option<&'a [u8]>,
}
impl<'a> Observation<'a> {
    pub fn new(record: &'a [u8], bearer: &'a str) -> Self {
        Self {
            record,
            bearer,
            peer: None,
            rssi_dbm: None,
            channel: None,
            received_us: None,
            last_seen_ms: None,
            age_ms: None,
            origin: Origin::Direct,
            retained: false,
            via: None,
        }
    }
    /// Encodes into the caller's packet/output storage, without allocation.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        if self.record.is_empty()
            || self.bearer.is_empty()
            || self.via.is_some_and(|v| v.len() != 8)
        {
            return None;
        }
        let mut e = Encoder::from_slice(out);
        e.begin_map().ok()?;
        e.uint(0).ok()?;
        e.uint(1).ok()?;
        if let Some(peer) = self.peer {
            e.uint(1).ok()?;
            e.bytes(&peer).ok()?;
        }
        if let Some(rssi) = self.rssi_dbm {
            e.uint(2).ok()?;
            e.int(rssi as i64).ok()?;
        }
        if let Some(channel) = self.channel {
            e.uint(3).ok()?;
            e.uint(channel as u64).ok()?;
        }
        if let Some(time) = self.received_us {
            e.uint(4).ok()?;
            e.uint(time).ok()?;
        }
        e.uint(6).ok()?;
        e.bytes(self.record).ok()?;
        if let Some(time) = self.last_seen_ms {
            e.uint(7).ok()?;
            e.uint(time).ok()?;
        }
        e.uint(8).ok()?;
        e.uint(self.origin as u64).ok()?;
        e.uint(9).ok()?;
        e.bytes(self.bearer.as_bytes()).ok()?;
        e.uint(10).ok()?;
        e.bool(self.retained).ok()?;
        if let Some(via) = self.via {
            e.uint(11).ok()?;
            e.bytes(via).ok()?;
        }
        if let Some(age) = self.age_ms {
            e.uint(12).ok()?;
            e.uint(age).ok()?;
        }
        e.end().ok()?;
        Some(e.len())
    }
    /// Decode one sequence item; fields are optional/order-independent.
    pub fn decode(data: &'a [u8]) -> Option<Self> {
        let mut d = Decoder::new(data);
        d.begin_tagged_or_map().ok()?;
        let mut row = Self::new(&[], "");
        let mut kind = None;
        let mut seen = 0u16;
        while !d.at_container_end() {
            let key = d.uint().ok()?;
            if key <= 12 {
                let bit = 1 << key;
                if seen & bit != 0 {
                    return None;
                }
                seen |= bit;
            }
            match key {
                0 => kind = Some(d.uint().ok()?),
                1 => row.peer = Some(d.bytes().ok()?.try_into().ok()?),
                2 => row.rssi_dbm = Some(i16::try_from(d.int().ok()?).ok()?),
                3 => row.channel = Some(u8::try_from(d.uint().ok()?).ok()?),
                4 => row.received_us = Some(d.uint().ok()?),
                6 => row.record = d.bytes().ok()?,
                7 => row.last_seen_ms = Some(d.uint().ok()?),
                8 => {
                    row.origin = match d.uint().ok()? {
                        0 => Origin::Direct,
                        1 => Origin::Crawled,
                        _ => return None,
                    }
                }
                9 => row.bearer = core::str::from_utf8(d.bytes().ok()?).ok()?,
                10 => row.retained = d.bool().ok()?,
                11 => {
                    let via = d.bytes().ok()?;
                    if via.len() != 8 {
                        return None;
                    }
                    row.via = Some(via);
                }
                12 => row.age_ms = Some(d.uint().ok()?),
                _ => d.skip().ok()?,
            }
        }
        (d.is_finished() && kind == Some(1) && !row.record.is_empty() && !row.bearer.is_empty())
            .then_some(row)
    }
}
