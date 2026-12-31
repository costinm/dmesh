//! Core DMesh control-plane schema.
//!
//! These methods use the canonical tagged envelope and deliberately fit in a
//! single bearer message.  UART, UDP6, NAN service discovery/follow-ups,
//! ESP-NOW actions, LoRa, and a QUIC stream can therefore invoke the same
//! operation.  Reliability and ordering are properties of the selected
//! bearer, not of this schema.

use fval::wire::{Decoder, Encoder, SliceSink};
use frpc::envelope::{Record, decode};

/// Component for device-local settings and transport lifecycle.  Board modules
/// receive their own component IDs rather than adding methods here.
pub const CONTROL_COMPONENT: u64 = 1;
pub const SETTINGS_GET: u64 = 1;
pub const SETTINGS_SET: u64 = 2;
pub const SETTINGS_LIST: u64 = 3;
/// Complete declarative volatile transport profile. An all-off profile is the
/// sole stop representation; callers must not model lifecycle as imperative
/// start/stop commands.
pub const TRANSPORT_SET: u64 = 4;

const FIELD_KEY: u64 = 1;
const FIELD_VALUE: u64 = 2;
const FIELD_MODE: u64 = 1;
// Shared transport declaration for DMesh firmware, Android and host. It has
// the same fields and tagged-CBOR representation as esp-xip-modules' profile
// (src/transport_profile/mod.rs); keep both sides in sync via docs/transport-cbor.md.
// Android/host's generated platform_api::TransportSetRequest uses that schema too.
pub use crate::transport_profile::{TransportConfig, TransportKind};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request<'a> {
    SettingsGet {
        key: &'a [u8],
    },
    SettingsSet {
        key: &'a [u8],
        value: &'a [u8],
    },
    SettingsList,
    TransportSet {
        kind: TransportKind,
        config: TransportConfig<'a>,
    },
}

/// Platform adapter for the common control component. The trait deliberately
/// receives typed operations rather than CBOR: host configuration, ESP NVS,
/// and radio owners share the same routing and validation below.
pub trait Handler {
    type Error;

    fn settings_get(&mut self, key: &[u8]) -> Result<(), Self::Error>;
    fn settings_set(&mut self, key: &[u8], value: &[u8]) -> Result<(), Self::Error>;
    fn settings_list(&mut self) -> Result<(), Self::Error>;
    fn transport_set(
        &mut self,
        kind: TransportKind,
        config: TransportConfig<'_>,
    ) -> Result<(), Self::Error>;
}

/// Error returned by the shared tagged-control dispatcher.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DispatchError<E> {
    MalformedOrDirected,
    Handler(E),
}

/// Decode and apply one local control record. Directed records (`to`) are
/// rejected before an adapter runs.
pub fn dispatch<H: Handler>(packet: &[u8], handler: &mut H) -> Result<(), DispatchError<H::Error>> {
    let request = decode_request(packet).ok_or(DispatchError::MalformedOrDirected)?;
    dispatch_request(request, handler).map_err(DispatchError::Handler)
}

/// Apply an already-decoded request. This is useful after a mesh-aware ingress
/// has selected a local destination without re-parsing or copying CBOR.
pub fn dispatch_request<H: Handler>(request: Request<'_>, handler: &mut H) -> Result<(), H::Error> {
    match request {
        Request::SettingsGet { key } => handler.settings_get(key),
        Request::SettingsSet { key, value } => handler.settings_set(key, value),
        Request::SettingsList => handler.settings_list(),
        Request::TransportSet { kind, config } => handler.transport_set(kind, config),
    }
}

/// Decode one local tagged direct-control request. Directed records (`to`) are
/// rejected here: a mesh-aware bearer must route `to` to a next hop first and
/// only invoke `decode_record` after removing the routing metadata. A Recovery
/// device must never execute a `to` request as though it were addressed locally.
pub fn decode_request(packet: &[u8]) -> Option<Request<'_>> {
    let record = decode(packet)?;
    if record.to.is_some() {
        return None;
    }
    decode_record(record)
}

pub fn decode_record(record: Record<'_>) -> Option<Request<'_>> {
    if record.component.is_some()
        || record.cid != Some(CONTROL_COMPONENT as u32)
        || record.event.is_some()
    {
        return None;
    }
    match u64::from(record.method?) {
        SETTINGS_GET => {
            let fields = record.fields?;
            Some(Request::SettingsGet {
                key: field_bytes(fields, FIELD_KEY)?,
            })
        }
        SETTINGS_SET => {
            let fields = record.fields?;
            Some(Request::SettingsSet {
                key: field_bytes(fields, FIELD_KEY)?,
                value: field_bytes(fields, FIELD_VALUE)?,
            })
        }
        // Schema adapters are allowed to omit an empty map.  Treat that as
        // equivalent to the compact CBOR encoder's `{}` so `settings.list`
        // is a normal tagged stream handler on every bearer.
        SETTINGS_LIST => record.fields.map_or(Some(Request::SettingsList), |fields| {
            map_is_empty(fields).then_some(Request::SettingsList)
        }),
        TRANSPORT_SET => {
            let fields = record.fields?;
            Some(Request::TransportSet {
                kind: transport_kind(field_uint(fields, FIELD_MODE)?)?,
                config: decode_transport_config(fields)?,
            })
        }
        _ => None,
    }
}

use crate::transport_profile::transport_kind;
fn decode_transport_config(encoded: &[u8]) -> Option<TransportConfig<'_>> {
    crate::transport_profile::decode_config(encoded)
}

fn map_is_empty(encoded: &[u8]) -> bool {
    let mut d = Decoder::new(encoded);
    d.begin_tagged_or_map().is_ok() && d.at_container_end() && d.is_finished()
}

fn field_bytes<'a>(encoded: &'a [u8], wanted: u64) -> Option<&'a [u8]> {
    let mut d = Decoder::new(encoded);
    d.begin_tagged_or_map().ok()?;
    let mut result = None;
    while !d.at_container_end() {
        let key = d.uint().ok()?;
        if key == wanted {
            result = Some(d.bytes().ok()?);
        } else {
            d.skip().ok()?;
        }
    }
    d.is_finished()
        .then_some(result?)
        .filter(|value| !value.is_empty())
}

fn field_uint(encoded: &[u8], wanted: u64) -> Option<u64> {
    let mut d = Decoder::new(encoded);
    d.begin_tagged_or_map().ok()?;
    let mut result = None;
    while !d.at_container_end() {
        let key = d.uint().ok()?;
        if key == wanted {
            result = Some(d.uint().ok()?);
        } else {
            d.skip().ok()?;
        }
    }
    d.is_finished().then_some(result?)
}

/// Fixed-buffer request encoder shared by device tests and host adapters.
pub fn encode_request(request: Request<'_>, id: Option<u64>, out: &mut [u8]) -> Option<usize> {
    let mut e = Encoder::from_slice(out);
    e.begin_tagged().ok()?;
    e.uint(2).ok()?;
    e.uint(match request {
        Request::SettingsGet { .. } => SETTINGS_GET,
        Request::SettingsSet { .. } => SETTINGS_SET,
        Request::SettingsList => SETTINGS_LIST,
        Request::TransportSet { .. } => TRANSPORT_SET,
    })
    .ok()?;
    if let Some(id) = id {
        e.uint(3).ok()?;
        e.uint(id).ok()?;
    }
    e.uint(5).ok()?;
    e.begin_tagged().ok()?;
    match request {
        Request::SettingsGet { key } => {
            e.uint(FIELD_KEY).ok()?;
            e.bytes(key).ok()?;
        }
        Request::SettingsSet { key, value } => {
            e.uint(FIELD_KEY).ok()?;
            e.bytes(key).ok()?;
            e.uint(FIELD_VALUE).ok()?;
            e.bytes(value).ok()?;
        }
        Request::SettingsList => {}
        Request::TransportSet { kind, config } => {
            e.uint(FIELD_MODE).ok()?;
            e.uint(u64::from(crate::transport_profile::mode(Some(kind))))
                .ok()?;
            encode_config(config, &mut e)?;
        }
    }
    e.end().ok()?;
    e.uint(13).ok()?;
    e.uint(CONTROL_COMPONENT).ok()?;
    e.end().ok()?;
    Some(e.len())
}

fn encode_config(config: TransportConfig<'_>, e: &mut Encoder<SliceSink<'_>>) -> Option<()> {
    crate::transport_profile::encode_config_into(config, e)
}

#[cfg(test)]
mod tests {
    #[test]
    fn transport_bssid_accepts_catalog_text_and_binary() {
        use fval::wire::op;
        // Tagged request-field maps, matching the generated catalog wire type.
        let mut text = vec![op::TAGGED, 3, 0x80 | 17];
        text.extend_from_slice(b"aa:BB:02:03:04:05");
        text.push(op::BREAK);
        let binary = [op::TAGGED, 3, 0x86, 0xaa, 0xbb, 2, 3, 4, 5, op::BREAK];
        for encoded in [text.as_slice(), binary.as_slice()] {
            assert_eq!(super::decode_transport_config(encoded).unwrap().bssid,
                Some([0xaa, 0xbb, 2, 3, 4, 5]));
        }
        assert!(crate::transport_profile::parse_bssid_text(b"aa-bb-02-03-04-05").is_none());
        assert!(crate::transport_profile::parse_bssid_text(b"aa:gg:02:03:04:05").is_none());
        assert!(super::decode_transport_config(&[op::TAGGED, 3, 0x85, b'a', b'b', b'c', b'd', b'e', op::BREAK]).is_none());
        assert!(super::decode_transport_config(&[op::TAGGED, 3, 0x87, b'a', b'b', b'c', b'd', b'e', b'f', b'g', op::BREAK]).is_none());
    }
    use super::*;
    #[test]
    fn settings_and_transport_requests_use_one_canonical_record() {
        let mut wire = [0; 96];
        let used = encode_request(
            Request::SettingsSet {
                key: b"ssid",
                value: b"DIRECT-test",
            },
            Some(7),
            &mut wire,
        )
        .unwrap();
        assert_eq!(
            decode_request(&wire[..used]),
            Some(Request::SettingsSet {
                key: b"ssid",
                value: b"DIRECT-test"
            })
        );
        let used = encode_request(
            Request::TransportSet {
                kind: TransportKind::Nan,
                config: TransportConfig::default(),
            },
            None,
            &mut wire,
        )
        .unwrap();
        assert_eq!(
            decode_request(&wire[..used]),
            Some(Request::TransportSet {
                kind: TransportKind::Nan,
                config: TransportConfig::default(),
            })
        );
    }

    #[test]
    fn settings_set_encodes_binary_value_as_cbor_bytes() {
        let mut wire = [0u8; 96];
        let used = encode_request(
            Request::SettingsSet {
                key: b"cp",
                value: &[0, 0xff, 1],
            },
            None,
            &mut wire,
        )
        .unwrap();
        // The raw 0x83 bytes header carries binary bytes without UTF-8 checks.
        assert!(
            wire[..used]
                .windows(4)
                .any(|window| window == [0x83, 0, 0xff, 1])
        );
        assert_eq!(
            decode_request(&wire[..used]),
            Some(Request::SettingsSet {
                key: b"cp",
                value: &[0, 0xff, 1]
            })
        );
    }

    #[test]
    fn transport_set_captures_one_complete_radio_profile() {
        let mut wire = [0; 96];
        let config = TransportConfig {
            ssid: Some(b"Direct-test"),
            raw_tx_rate: Some(54),
            sta_driver_tx: Some(true),
            now: Some(1),
            nan_dw_interval: Some(8),
            ndp: Some(1),
            ap: Some(1),
            ble: Some(1),
            ..TransportConfig::default()
        };
        let used = encode_request(
            Request::TransportSet {
                kind: TransportKind::Sta,
                config,
            },
            Some(8),
            &mut wire,
        )
        .unwrap();
        assert_eq!(
            decode_request(&wire[..used]),
            Some(Request::TransportSet {
                kind: TransportKind::Sta,
                config,
            })
        );
    }

    #[test]
    fn settings_list_allows_schema_omitted_empty_fields() {
        // The JSON/schema bridge does not need to materialize an empty
        // fields map.  This must decode identically to `encode_request` so
        // the stream handler is not formatter- or bearer-dependent.
        let wire = [
            fval::wire::op::TAGGED,
            2,
            SETTINGS_LIST as u8,
            3,
            7,
            13,
            CONTROL_COMPONENT as u8,
            fval::wire::op::BREAK,
        ];
        assert_eq!(decode_request(&wire), Some(Request::SettingsList));
    }

    #[test]
    fn directed_control_is_not_executed_locally() {
        use fval::wire::op;
        // {method: settings.list, fields: {}, to: "e7", cid: 1}
        let wire = [
            op::TAGGED,
            2,
            3,
            5,
            op::TAGGED,
            op::BREAK,
            9,
            0x82,
            b'e',
            b'7',
            13,
            1,
            op::BREAK,
        ];
        assert_eq!(decode_request(&wire), None);
    }

    #[derive(Default)]
    struct RecordingHandler {
        transport: Option<TransportKind>,
    }

    impl Handler for RecordingHandler {
        type Error = ();

        fn settings_get(&mut self, _: &[u8]) -> Result<(), Self::Error> {
            Ok(())
        }
        fn settings_set(&mut self, _: &[u8], _: &[u8]) -> Result<(), Self::Error> {
            Ok(())
        }
        fn settings_list(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
        fn transport_set(
            &mut self,
            kind: TransportKind,
            config: TransportConfig<'_>,
        ) -> Result<(), Self::Error> {
            assert_eq!(config.raw_tx_rate, Some(54));
            self.transport = Some(kind);
            Ok(())
        }
    }

    #[test]
    fn shared_dispatcher_reaches_the_set_owner_once() {
        let mut wire = [0; 96];
        let physical = TransportConfig {
            raw_tx_rate: Some(54),
            ..TransportConfig::default()
        };
        let used = encode_request(
            Request::TransportSet {
                kind: TransportKind::Sta,
                config: physical,
            },
            None,
            &mut wire,
        )
        .unwrap();
        let mut handler = RecordingHandler::default();
        dispatch(&wire[..used], &mut handler).unwrap();
        assert_eq!(handler.transport, Some(TransportKind::Sta));
    }

    #[test]
    fn transport_set_round_trips_explicit_open_mode() {
        let mut wire = [0; 96];
        let request = Request::TransportSet {
            kind: TransportKind::Sta,
            config: TransportConfig {
                ssid: Some(b"DIRECT-dmesh"),
                open: Some(true),
                ..TransportConfig::default()
            },
        };
        let used = encode_request(request, Some(10), &mut wire).unwrap();
        assert_eq!(decode_request(&wire[..used]), Some(request));
    }

    #[test]
    fn transport_set_round_trips_921600_uart_selector() {
        let request = Request::TransportSet {
            kind: TransportKind::Uart,
            config: TransportConfig { uart: Some(9), ..Default::default() },
        };
        let mut wire = [0; 96];
        let used = encode_request(request, Some(10), &mut wire).unwrap();
        assert_eq!(decode_request(&wire[..used]), Some(request));
        let invalid = Request::TransportSet {
            kind: TransportKind::Uart,
            config: TransportConfig { uart: Some(10), ..Default::default() },
        };
        assert!(encode_request(invalid, None, &mut wire).is_none());
    }
}
