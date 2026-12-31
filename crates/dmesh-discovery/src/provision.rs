//! Private node control provisioning record carried only by a verified local bearer.
//! A public NAN invitation opens a short window but never carries credentials.

use fval::wire::{Decoder, Encoder};
use frpc::envelope::{self as tagged, Record};

pub const COMPONENT: u64 = 210;
pub const INSTALL: u64 = 1;
pub const UNPAIR: u64 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Install<'a> {
    pub name: &'a str,
    pub root_public_key: &'a [u8],
    pub secret: &'a [u8],
}

pub fn encode_install(id: u64, install: Install<'_>, out: &mut [u8]) -> Option<usize> {
    if !valid_install(install) {
        return None;
    }
    let mut e = Encoder::from_slice(out);
    e.begin_tagged().ok()?;
    e.uint(2).ok()?;
    e.uint(INSTALL).ok()?;
    e.uint(3).ok()?;
    e.uint(id).ok()?;
    e.uint(5).ok()?;
    e.begin_tagged().ok()?;
    e.uint(1).ok()?;
    e.bytes(install.name.as_bytes()).ok()?;
    e.uint(2).ok()?;
    e.bytes(install.root_public_key).ok()?;
    e.uint(3).ok()?;
    e.bytes(install.secret).ok()?;
    e.end().ok()?;
    e.uint(13).ok()?;
    e.uint(COMPONENT).ok()?;
    e.end().ok()?;
    Some(e.len())
}

pub fn decode_install(record: Record<'_>) -> Option<Install<'_>> {
    if record.component.is_some()
        || record.cid != Some(COMPONENT as u32)
        || record.method != Some(INSTALL as u32)
        || record.event.is_some()
        || record.id.is_none()
        || record.to.is_some()
        || record.params.is_some()
        || record.data.is_some()
        || record.result.is_some()
        || record.error.is_some()
    {
        return None;
    }
    let mut d = Decoder::new(record.fields?);
    d.begin_tagged_or_map().ok()?;
    let (mut name, mut root, mut secret) = (None, None, None);
    let mut count = 0u8;
    while !d.at_container_end() {
        count += 1;
        match d.uint().ok()? {
            1 if name.is_none() => name = Some(core::str::from_utf8(d.bytes().ok()?).ok()?),
            2 if root.is_none() => root = Some(d.bytes().ok()?),
            3 if secret.is_none() => secret = Some(d.bytes().ok()?),
            _ => return None,
        }
    }
    if count != 3 || !d.is_finished() {
        return None;
    }
    let install = Install {
        name: name?,
        root_public_key: root?,
        secret: secret?,
    };
    valid_install(install).then_some(install)
}

fn valid_install(value: Install<'_>) -> bool {
    !value.name.is_empty()
        && value.name.len() <= crate::announce::MAX_DEVICE_NAME
        && !value.name.as_bytes().contains(&0)
        && value.root_public_key.len() == 33
        && matches!(value.root_public_key[0], 2 | 3)
        && value.secret.len() == 32
}

pub fn encode_unpair(id: u64, out: &mut [u8]) -> Option<usize> {
    tagged::encode_numeric_empty_request(COMPONENT as u32, UNPAIR as u32, id, out)
}

pub fn is_unpair(record: Record<'_>) -> bool {
    record.component.is_none()
        && record.cid == Some(COMPONENT as u32)
        && record.method == Some(UNPAIR as u32)
        && record.event.is_none()
        && record.id.is_some()
        && record.fields.is_none()
        && record.params.is_none()
        && record.data.is_none()
        && record.result.is_none()
        && record.error.is_none()
        && record.to.is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_round_trip_preserves_binary_credentials_and_rejects_bad_keys() {
        let root = [2; 33];
        let secret = [7; 32];
        let install = Install {
            name: "sensor",
            root_public_key: &root,
            secret: &secret,
        };
        let mut wire = [0; 160];
        let len = encode_install(7, install, &mut wire).unwrap();
        assert_eq!(
            decode_install(tagged::decode(&wire[..len]).unwrap()),
            Some(install)
        );
        let bad = Install {
            root_public_key: &[4; 33],
            ..install
        };
        assert!(encode_install(7, bad, &mut wire).is_none());
    }
}
