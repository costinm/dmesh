//! Bounded Part 2 (`fval::flat`) snapshot of local interfaces, addresses, and reachability.

extern crate alloc;

use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use fval::flat::{Flat, Kind, Val};

pub const MAX_NETWORKS: usize = 32;
pub const MAX_VALUES: usize = 32;
pub const MAX_TEXT: usize = 256;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalNetwork {
    pub interface: String,
    pub up: bool,
    pub multicast: bool,
    pub active: bool,
    pub internet: bool,
    pub validated: bool,
    pub metered: bool,
    pub addresses: Vec<String>,
    pub dns_servers: Vec<String>,
    pub gateways: Vec<String>,
    pub transports: Vec<String>,
    /// Optional Wi-Fi SSID. It is routing metadata reported by an adapter;
    /// callers must not use it as peer identity or authorization.
    pub ssid: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalNetworks {
    pub networks: Vec<LocalNetwork>,
}

/// Replace-only view of platform-observed networks.  Android, Linux, and
/// test adapters submit the same bounded snapshot; none owns a parallel
/// platform-specific network schema.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalNetworkTable {
    pub networks: alloc::collections::BTreeMap<String, LocalNetwork>,
}

impl LocalNetworkTable {
    pub fn replace(&mut self, snapshot: LocalNetworks) -> Option<()> {
        let mut replacement = alloc::collections::BTreeMap::new();
        for network in snapshot.networks {
            if replacement
                .insert(network.interface.clone(), network)
                .is_some()
            {
                return None;
            }
        }
        self.networks = replacement;
        Some(())
    }
}

#[cfg(feature = "std")]
pub fn json_network(network: &LocalNetwork) -> serde_json::Value {
    serde_json::json!({
        "interface": network.interface,
        "up": network.up,
        "multicast": network.multicast,
        "active": network.active,
        "internet": network.internet,
        "validated": network.validated,
        "metered": network.metered,
        "addresses": network.addresses,
        "dns_servers": network.dns_servers,
        "gateways": network.gateways,
        "transports": network.transports,
        "ssid": network.ssid,
    })
}

fn text(val: Val<'_>) -> Option<String> {
    let value = val.as_bytes().ok()?;
    if value.len() > MAX_TEXT {
        return None;
    }
    core::str::from_utf8(value).ok().map(ToString::to_string)
}

fn texts(val: Val<'_>) -> Option<Vec<String>> {
    if val.kind().ok()? != Kind::List {
        return None;
    }
    let count = val.len().ok()?;
    if count > MAX_VALUES {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        out.push(text(val.at(i).ok()?)?);
    }
    Some(out)
}

fn field(val: Val<'_>, row: &mut LocalNetwork, key: &str) -> Option<()> {
    match key {
        "interface" => row.interface = text(val)?,
        "up" => row.up = val.as_bool().ok()?,
        "multicast" => row.multicast = val.as_bool().ok()?,
        "active" => row.active = val.as_bool().ok()?,
        "internet" => row.internet = val.as_bool().ok()?,
        "validated" => row.validated = val.as_bool().ok()?,
        "metered" => row.metered = val.as_bool().ok()?,
        "addresses" => row.addresses = texts(val)?,
        "dns_servers" => row.dns_servers = texts(val)?,
        "gateways" => row.gateways = texts(val)?,
        "transports" => row.transports = texts(val)?,
        "ssid" => row.ssid = Some(text(val)?),
        _ => {}
    }
    Some(())
}

fn network(val: Val<'_>) -> Option<LocalNetwork> {
    if val.kind().ok()? != Kind::Map {
        return None;
    }
    let count = val.len().ok()?;
    let mut row = LocalNetwork::default();
    for i in 0..count {
        let (k, v) = val.pair_at(i).ok()?;
        let key = core::str::from_utf8(k.as_bytes().ok()?).ok()?;
        field(v, &mut row, key)?;
    }
    (!row.interface.is_empty() && row.interface.len() <= MAX_TEXT).then_some(row)
}

/// Decode the shared bounded Part 2 (`fval::flat`) snapshot. Unknown fields are
/// validated and ignored, so compatible adapters can add observations without a
/// Java-only schema fork.
pub fn decode_snapshot(input: &[u8]) -> Option<LocalNetworks> {
    let flat = Flat::from_bytes(input).ok()?;
    flat.validate_all().ok()?;
    let root = flat.root();
    if root.kind().ok()? != Kind::Map {
        return None;
    }
    let count = root.len().ok()?;
    let mut result = LocalNetworks::default();
    for i in 0..count {
        let (k, v) = root.pair_at(i).ok()?;
        let key = core::str::from_utf8(k.as_bytes().ok()?).ok()?;
        if key != "networks" {
            continue;
        }
        if v.kind().ok()? != Kind::List {
            return None;
        }
        let n_count = v.len().ok()?;
        if n_count > MAX_NETWORKS {
            return None;
        }
        for j in 0..n_count {
            result.networks.push(network(v.at(j).ok()?)?);
        }
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fval::flat::{Builder, SliceStorage, StagedSlot};

    #[test]
    fn decodes_bounded_snapshot() {
        let mut buf = [0u8; 512];
        let mut staged = [StagedSlot::Inline(0); 64];
        let mut b = Builder::from_slices(&mut buf, &mut staged);
        b.begin_map().unwrap();
        b.bytes(b"networks").unwrap();
        b.begin_list().unwrap();
        b.begin_map().unwrap();
        for (key, value) in [(b"interface".as_slice(), b"wlan0".as_slice())] {
            b.bytes(key).unwrap();
            b.bytes(value).unwrap();
        }
        for key in [
            b"up".as_slice(),
            b"multicast",
            b"active",
            b"internet",
            b"validated",
            b"metered",
        ] {
            b.bytes(key).unwrap();
            b.bool(true).unwrap();
        }
        for key in [
            b"addresses".as_slice(),
            b"dns_servers",
            b"gateways",
            b"transports",
        ] {
            b.bytes(key).unwrap();
            b.begin_list().unwrap();
            b.end().unwrap();
        }
        b.end().unwrap();
        b.end().unwrap();
        b.end().unwrap();
        let storage: SliceStorage<'_> = b.finish_storage().unwrap();
        let snapshot = decode_snapshot(storage.into_written()).unwrap();
        assert_eq!(snapshot.networks[0].interface, "wlan0");
        assert!(snapshot.networks[0].validated);
    }

    #[test]
    fn replacement_table_rejects_duplicate_interfaces() {
        let mut table = LocalNetworkTable::default();
        assert!(
            table
                .replace(LocalNetworks {
                    networks: vec![LocalNetwork {
                        interface: "wlan0".into(),
                        ..LocalNetwork::default()
                    }],
                })
                .is_some()
        );
        assert!(
            table
                .replace(LocalNetworks {
                    networks: vec![
                        LocalNetwork {
                            interface: "wlan0".into(),
                            ..LocalNetwork::default()
                        },
                        LocalNetwork {
                            interface: "wlan0".into(),
                            ..LocalNetwork::default()
                        },
                    ],
                })
                .is_none()
        );
    }
}
