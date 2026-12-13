#![no_std]

//! Runtime-neutral UART framing shared by host forwarding and ESP32 firmware.

extern crate alloc;
#[cfg(feature = "host")]
extern crate std;

/// Low-level codec API. It is public only so the Wi-Fi backend can reuse the
/// implementation; it is not part of the service command API.
#[doc(hidden)]
pub mod codec;
pub mod pool;

/// Marker for one complete QUIC-lite packet inside a decoded PPP record.
/// Every QUIC-lite packet type uses this envelope; packet classification stays
/// in QUIC-lite.
pub const PACKET_MARKER: u8 = 0xf7;
/// Sideband control record that asks a sleepy Main device to remain awake for
/// its configured debug grace period. It is not a QUIC packet.
pub const WAKE_MARKER: u8 = 0xf8;

/// Experimental physical-UART baud negotiation, distinct from QUIC and wake.
/// Record: marker, operation (request=0, acknowledged=1), baud in big endian.
pub const BAUD_MARKER: u8 = 0xf9;

/// Physical PPP port for raw module console payloads (`XIP_PORT_CONSOLE`).
pub const PORT_CONSOLE: u32 = 1;
/// Alternate QUIC PPP serial port (`XIP_PORT_QUIC2`, `243`).
pub const PORT_QUIC2: u32 = 243;
/// Standalone `quic-mux` PPP serial port (`modules/mod_mux` `--port 245`).
pub const PORT_MUX: u32 = 245;
/// QUIC / CBOR-datagram PPP port (`XIP_PORT_QUIC`, `0xf7`).
pub const PORT_QUIC: u32 = PACKET_MARKER as u32;
/// Local byte-triggered wake acknowledgement port (`0xf8`).
pub const PORT_WAKE: u32 = WAKE_MARKER as u32;
/// Volatile physical-UART baud exchange control port (`0xf9`).
pub const PORT_BAUD: u32 = BAUD_MARKER as u32;
/// Bootloader/runtime recovery PPP port (`250`).
pub const PORT_RECOVERY: u32 = 250;
/// Live NAN report PPP port (`251`).
pub const PORT_NAN_REPORT: u32 = 251;
/// Version word for `0x444d_0002` tagged-CBOR long-header datagrams.
///
/// Kept intentionally (with encryption planned separately) because on ESP32 these direct datagrams
/// have lower overhead and are simpler than QUIC datagrams inside a framed QUIC payload.
pub const VERSION_CBOR: u32 = 0x444d_0002;

/// Supported physical UART baud rates across host termios and ESP32 drivers.
pub const SUPPORTED_BAUDS: &[u32] = &[
    115_200,
    230_400,
    460_800,
    921_600,
    1_000_000,
    1_152_000,
    1_500_000,
    2_000_000,
    2_500_000,
    3_000_000,
    3_500_000,
    4_000_000,
];

/// Return whether `baud` is supported by the physical UART baud handshake.
pub const fn is_supported_baud(baud: u32) -> bool {
    matches!(
        baud,
        115_200
            | 230_400
            | 460_800
            | 921_600
            | 1_000_000
            | 1_152_000
            | 1_500_000
            | 2_000_000
            | 2_500_000
            | 3_000_000
            | 3_500_000
            | 4_000_000
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BaudHandshake {
    pub acknowledged: bool,
    pub baud: u32,
}

impl BaudHandshake {
    pub fn record(self) -> Option<[u8; 6]> {
        if !is_supported_baud(self.baud) {
            return None;
        }
        let baud = self.baud.to_be_bytes();
        Some([BAUD_MARKER, self.acknowledged as u8, baud[0], baud[1], baud[2], baud[3]])
    }

    pub fn decode(record: &[u8]) -> Option<Self> {
        if record.len() != 6 || record[0] != BAUD_MARKER || record[1] > 1 {
            return None;
        }
        let handshake = Self {
            acknowledged: record[1] == 1,
            baud: u32::from_be_bytes(record[2..6].try_into().ok()?),
        };
        handshake.record()?;
        Some(handshake)
    }
}

#[deprecated(note = "UART carries opaque QUIC packets; use PACKET_MARKER")]
pub const DATAGRAM_MARKER: u8 = PACKET_MARKER;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketFrameError {
    Empty,
    NotPacket,
    PayloadTooLarge,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DatagramFrameError {
    Empty,
    NotDatagram,
    PayloadTooLarge,
}

/// Remove the UART bearer envelope without inspecting the QUIC-lite packet.
pub fn decode_packet(payload: &[u8]) -> Result<&[u8], PacketFrameError> {
    let Some((&marker, packet)) = payload.split_first() else {
        return Err(PacketFrameError::Empty);
    };
    if marker != PACKET_MARKER {
        return Err(PacketFrameError::NotPacket);
    }
    if packet.is_empty() {
        return Err(PacketFrameError::Empty);
    }
    if packet.len() > frpc::pool::DEFAULT_MAX_PAYLOAD {
        return Err(PacketFrameError::PayloadTooLarge);
    }
    Ok(packet)
}

/// Construct a streaming PPP encoder for one opaque packet.
pub fn encode_packet(packet: &[u8]) -> codec::Result<codec::Encoder<'_>> {
    if packet.is_empty() {
        return Err(codec::Error::EmptyPayload);
    }
    codec::Encoder::new_prefixed(
        PACKET_MARKER,
        packet,
        frpc::pool::DEFAULT_MAX_PAYLOAD + 1,
    )
}

/// Construct the single-record UART wake request.
pub fn encode_wake() -> codec::Result<codec::Encoder<'static>> {
    codec::Encoder::new(&[WAKE_MARKER], 1)
}

/// Encode one physical PPP record for `port`: `0x7e port payload 0x7e` with
/// `0x7e`/`0x7d` escaped as `0x7d (byte ^ 0x20)`.
pub fn encode_port_record(port: u32, payload: &[u8]) -> alloc::vec::Vec<u8> {
    let mut out = alloc::vec::Vec::with_capacity(payload.len() + 4);
    out.push(codec::UART_FLAG);
    out.push(port as u8);
    for &byte in payload {
        if byte == codec::UART_FLAG || byte == codec::UART_ESCAPE {
            out.push(codec::UART_ESCAPE);
            out.push(byte ^ codec::UART_ESCAPE_XOR);
        } else {
            out.push(byte);
        }
    }
    out.push(codec::UART_FLAG);
    out
}

/// One decoded unit from the mixed PPP + sideband-text UART stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PortEvent {
    Text(alloc::vec::Vec<u8>),
    Record(u32, alloc::vec::Vec<u8>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PortFrameState {
    Wait,
    Start,
    Body,
}

/// Incremental streaming parser cutting incoming bytes into escaped PPP port
/// records and unframed between-record diagnostic text.
#[derive(Clone, Debug)]
pub struct PortFrameReader {
    state: PortFrameState,
    escaped: bool,
    port: u32,
    record: alloc::vec::Vec<u8>,
    text: alloc::vec::Vec<u8>,
}

impl Default for PortFrameReader {
    fn default() -> Self {
        Self {
            state: PortFrameState::Wait,
            escaped: false,
            port: 0,
            record: alloc::vec::Vec::new(),
            text: alloc::vec::Vec::new(),
        }
    }
}

impl PortFrameReader {
    /// Reset framing and pending diagnostic text state cleanly at session boundaries.
    pub fn reset(&mut self) {
        self.state = PortFrameState::Wait;
        self.escaped = false;
        self.port = 0;
        self.record.clear();
        self.text.clear();
    }

    /// Feed a chunk of serial bytes and emit complete PPP records in order.
    pub fn feed(&mut self, bytes: &[u8]) -> alloc::vec::Vec<PortEvent> {
        let mut events = alloc::vec::Vec::new();
        for &raw in bytes {
            if raw == codec::UART_FLAG {
                match self.state {
                    PortFrameState::Wait => {
                        self.state = PortFrameState::Start;
                    }
                    PortFrameState::Start => {}
                    PortFrameState::Body => {
                        events.push(PortEvent::Record(
                            self.port,
                            core::mem::take(&mut self.record),
                        ));
                        self.state = PortFrameState::Wait;
                    }
                }
                self.escaped = false;
                continue;
            }
            let byte = if self.escaped {
                self.escaped = false;
                raw ^ codec::UART_ESCAPE_XOR
            } else if raw == codec::UART_ESCAPE {
                self.escaped = true;
                continue;
            } else {
                raw
            };
            match self.state {
                PortFrameState::Wait => self.text.push(byte),
                PortFrameState::Start => {
                    self.port = u32::from(byte);
                    self.state = PortFrameState::Body;
                }
                PortFrameState::Body => self.record.push(byte),
            }
        }
        events
    }

    /// Take sideband text accumulated between PPP frames since the last call.
    pub fn take_text(&mut self) -> alloc::vec::Vec<u8> {
        core::mem::take(&mut self.text)
    }
}

/// Construct a QUIC long-header packet (`0xc0`, version, DCID len + DCID,
/// SCID len + SCID, payload). CID lengths must fit in `0..=20`.
pub fn long_packet(version: u32, dcid: &[u8], scid: &[u8], payload: &[u8]) -> alloc::vec::Vec<u8> {
    assert!(
        dcid.len() <= 20 && scid.len() <= 20,
        "a connection ID is at most 20 bytes"
    );
    let mut out = alloc::vec::Vec::with_capacity(7 + dcid.len() + scid.len() + payload.len());
    out.push(0xc0);
    out.extend_from_slice(&version.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid);
    out.push(scid.len() as u8);
    out.extend_from_slice(scid);
    out.extend_from_slice(payload);
    out
}

/// Wrap a tagged-CBOR envelope in a `VERSION_CBOR` (`0x444d_0002`) long packet
/// with DCID `[1]` and SCID `[2]`.
pub fn wrap_cbor_request(envelope: &[u8]) -> alloc::vec::Vec<u8> {
    long_packet(VERSION_CBOR, &[1], &[2], envelope)
}

/// Unwrap a `VERSION_CBOR` (`0x444d_0002`) long packet and return the enclosed
/// tagged-CBOR envelope bytes.
pub fn unwrap_cbor_answer(packet: &[u8]) -> Option<&[u8]> {
    let (&first, rest) = packet.split_first()?;
    if (first & 0xc0) != 0xc0
        || rest.len() < 6
        || u32::from_be_bytes(rest[..4].try_into().ok()?) != VERSION_CBOR
    {
        return None;
    }
    let dcid = usize::from(*rest.get(4)?);
    let scid = usize::from(*rest.get(5 + dcid)?);
    if dcid > 20 || scid > 20 {
        return None;
    }
    rest.get(6 + dcid + scid..)
}

#[deprecated(note = "UART carries opaque QUIC packets; use decode_packet")]
pub fn decode_datagram(payload: &[u8]) -> Result<&[u8], DatagramFrameError> {
    decode_packet(payload).map_err(|error| match error {
        PacketFrameError::Empty => DatagramFrameError::Empty,
        PacketFrameError::NotPacket => DatagramFrameError::NotDatagram,
        PacketFrameError::PayloadTooLarge => DatagramFrameError::PayloadTooLarge,
    })
}

#[deprecated(note = "UART carries opaque QUIC packets; use encode_packet")]
pub fn encode_datagram(packet: &[u8]) -> codec::Result<codec::Encoder<'_>> {
    encode_packet(packet)
}

/// Linux UART device and asynchronous I/O. Firmware builds retain the
/// runtime-neutral codec, marker envelope, and pool-backed decoder above.
#[cfg(all(feature = "host", target_os = "linux"))]
pub mod host;
#[cfg(feature = "pair")]
pub mod host_pair;

#[cfg(test)]
mod datagram_tests {
    use super::*;

    #[test]
    fn baud_handshake_is_framed_sideband_not_quic() {
        for &baud in SUPPORTED_BAUDS {
            for acknowledged in [false, true] {
                let handshake = BaudHandshake { acknowledged, baud };
                let record = handshake.record().unwrap();
                let wire = codec::encode_payload(&record, 6).unwrap();
                let mut decoder = codec::Decoder::with_max(6);
                let records = decoder.push(&wire).unwrap();
                assert_eq!(BaudHandshake::decode(&records[0]), Some(handshake));
                assert_eq!(decode_packet(&records[0]), Err(PacketFrameError::NotPacket));
                assert!(BaudHandshake::decode(&record[..5]).is_none());
                let mut invalid = record;
                invalid[1] = 2;
                assert!(BaudHandshake::decode(&invalid).is_none());
            }
        }
        assert!(BaudHandshake { acknowledged: false, baud: 123456 }.record().is_none());
        assert!(BaudHandshake::decode(&[WAKE_MARKER]).is_none());
    }

    #[test]
    fn one_marker_wraps_every_opaque_quic_packet() {
        let mut encoder = encode_packet(&[0xc0, 1, 2]).unwrap();
        let mut wire = [0u8; 16];
        let used = encoder.write(&mut wire);
        assert!(encoder.is_finished());
        let mut decoder = codec::Decoder::with_max(16);
        let records = decoder.push(&wire[..used]).unwrap();
        assert_eq!(decode_packet(&records[0]), Ok(&[0xc0, 1, 2][..]));
        assert_eq!(decode_packet(&[1, 2]), Err(PacketFrameError::NotPacket));
    }

    #[test]
    fn wake_record_is_a_single_non_quic_sideband_marker() {
        let mut encoder = encode_wake().unwrap();
        let mut wire = [0u8; 8];
        let used = encoder.write(&mut wire);
        assert!(encoder.is_finished());
        let mut decoder = codec::Decoder::with_max(8);
        let records = decoder.push(&wire[..used]).unwrap();
        assert_eq!(records, alloc::vec![alloc::vec![WAKE_MARKER]]);
        assert_eq!(decode_packet(&records[0]), Err(PacketFrameError::NotPacket));
    }

    #[test]
    fn port_frame_reader_separates_records_and_text_across_chunks() {
        let mut wire = alloc::vec::Vec::from(&b"boot\r\n"[..]);
        wire.extend(encode_port_record(
            PORT_QUIC,
            &wrap_cbor_request(&[0xf4, 1, 20, 2, 5, 0xff]),
        ));
        wire.extend(&b"after\n"[..]);
        let mut reader = PortFrameReader::default();
        let mut events = alloc::vec::Vec::new();
        for byte in wire.chunks(1) {
            events.extend(reader.feed(byte));
        }
        assert_eq!(reader.take_text(), b"boot\r\nafter\n");
        assert_eq!(events.len(), 1);
        match &events[0] {
            PortEvent::Record(port, payload) => {
                assert_eq!(*port, PORT_QUIC);
                assert_eq!(unwrap_cbor_answer(payload), Some(&[0xf4, 1, 20, 2, 5, 0xff][..]));
            }
            other => panic!("unexpected event {other:?}"),
        }
        assert_eq!(
            unwrap_cbor_answer(&long_packet(0x444d_0001, &[1], &[2], &[1, 2])),
            None
        );
        assert_eq!(unwrap_cbor_answer(&[0xc0, 0x44, 0x4d, 0, 2, 25, 0]), None);
    }
}
