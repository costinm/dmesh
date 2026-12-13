//! Small, bearer-neutral device presence records.
//!
//! An announce is a direct tagged-CBOR record, so exactly the same bytes can
//! travel in UART, a NAN Service Info field, a NOW action, or an IPv6 UDP
//! datagram. The tagged envelope has no separate public-key slot: the current
//! optional P-256 key and signature are fields of this CBOR body. This is a
//! temporary layout; a later signed envelope may carry the key/signature
//! outside the announce body. Platform key storage and signing implementations
//! remain outside this bearer-neutral module.

use fval::wire::{Decoder, Encoder};
use frpc::envelope::{Name, Record, decode};
use alloc::{string::String, vec::Vec};
use core::sync::atomic::{AtomicU8, AtomicU16, Ordering};
use sha2::{Digest, Sha256};

const HANDOFF_EMPTY: u8 = 0;
const HANDOFF_WRITING: u8 = 1;
const HANDOFF_READY: u8 = 2;

/// One allocation-free callback-to-owner handoff for a small service record.
/// Producers never run semantic handlers on a radio callback stack; when the
/// slot is occupied they reject the new record so a later broadcast can retry.
pub struct ServiceInfoHandoff<const N: usize> {
    state: AtomicU8,
    peer: [AtomicU8; 6],
    len: AtomicU16,
    bytes: [AtomicU8; N],
}

impl<const N: usize> ServiceInfoHandoff<N> {
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(HANDOFF_EMPTY),
            peer: [const { AtomicU8::new(0) }; 6],
            len: AtomicU16::new(0),
            bytes: [const { AtomicU8::new(0) }; N],
        }
    }

    /// Retain a copied record if the slot is empty and it fits the capacity.
    pub fn try_store(&self, peer: [u8; 6], bytes: &[u8]) -> bool {
        if bytes.len() > N
            || bytes.len() > u16::MAX as usize
            || self
                .state
                .compare_exchange(
                    HANDOFF_EMPTY,
                    HANDOFF_WRITING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
        {
            return false;
        }
        for (target, value) in self.peer.iter().zip(peer) {
            target.store(value, Ordering::Relaxed);
        }
        for (target, value) in self.bytes.iter().zip(bytes.iter().copied()) {
            target.store(value, Ordering::Relaxed);
        }
        self.len.store(bytes.len() as u16, Ordering::Relaxed);
        self.state.store(HANDOFF_READY, Ordering::Release);
        true
    }

    /// Move the retained record into caller-owned storage. A too-small output
    /// leaves the record ready for a later, correctly sized receive buffer.
    pub fn take(&self, peer: &mut [u8; 6], output: &mut [u8]) -> Option<usize> {
        if self
            .state
            .compare_exchange(
                HANDOFF_READY,
                HANDOFF_WRITING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return None;
        }
        let len = usize::from(self.len.load(Ordering::Relaxed));
        if output.len() < len {
            self.state.store(HANDOFF_READY, Ordering::Release);
            return None;
        }
        for (target, source) in peer.iter_mut().zip(&self.peer) {
            *target = source.load(Ordering::Relaxed);
        }
        for (target, source) in output.iter_mut().zip(&self.bytes[..len]) {
            *target = source.load(Ordering::Relaxed);
        }
        self.state.store(HANDOFF_EMPTY, Ordering::Release);
        Some(len)
    }
}

impl<const N: usize> Default for ServiceInfoHandoff<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Construct announce signing bytes `{1: 6, 2: kind, 5: <fields without tag 6>}`
/// directly from received field bytes, requiring `TAGGED` (`0xF4`) and strictly
/// ascending unique tags (`> 0`).
pub fn signing_bytes_from_fields(kind: u64, fields: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut d = Decoder::new(fields);
    d.begin_tagged().ok()?;
    let mut prev_tag: Option<u64> = None;
    let mut sig_span: Option<(usize, usize)> = None;
    while !d.consume_break() {
        let start = d.position();
        let tag = d.uint().ok()?;
        if tag == 0 || prev_tag.is_some_and(|p| tag <= p) {
            return None;
        }
        prev_tag = Some(tag);
        d.validate_value().ok()?;
        let end = d.position();
        if tag == FIELD_SIGNATURE {
            sig_span = Some((start, end));
        }
    }
    if !d.is_finished() {
        return None;
    }
    let (sig_start, sig_end) = sig_span?;
    let mut e = Encoder::from_slice(out);
    e.begin_tagged().ok()?;
    e.uint(1).ok()?;
    e.uint(ANNOUNCE_COMPONENT).ok()?;
    e.uint(2).ok()?;
    e.uint(kind).ok()?;
    e.uint(5).ok()?;
    e.raw(&fields[..sig_start]).ok()?;
    e.raw(&fields[sig_end..]).ok()?;
    e.end().ok()?;
    Some(e.len())
}

/// Verify a host-observed signed identity directly from received `fields` bytes
/// before promoting it to ownership.
#[cfg(feature = "std")]
pub fn verify_identity_fields(announce: Announce, fields: &[u8]) -> bool {
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};

    if !announce.has_identity() {
        return true;
    }
    let digest = Sha256::digest(announce.public_key());
    if announce.device_id() != &digest[..announce.device_id().len()] {
        return false;
    }
    let Ok(signature) = Signature::from_slice(announce.signature()) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_sec1_bytes(announce.public_key()) else {
        return false;
    };
    let mut signed = alloc::vec![0u8; fields.len() + 32];
    let Some(used) = signing_bytes_from_fields(announce.kind, fields, &mut signed) else {
        return false;
    };
    key.verify(&signed[..used], &signature).is_ok()
}

/// Verify a host-observed signed identity directly from the received wire packet.
#[cfg(feature = "std")]
pub fn verify_identity(packet: &[u8]) -> bool {
    let Some(record) = decode(packet) else {
        return false;
    };
    let Some(fields) = record.fields else {
        return false;
    };
    let Some(announce) = decode_record(record) else {
        return false;
    };
    verify_identity_fields(announce, fields)
}

/// Tagged component reserved for one-way presence records.
pub const ANNOUNCE_COMPONENT: u64 = 6;
/// Compatibility service port for ESP announcements predating udp_port.
/// Distinct from the multicast discovery socket and legacy event port.
pub const DEFAULT_ESP_UDP_PORT: u16 = 3339;
pub const ANNOUNCE_DISCOVERY: u64 = 2;
/// Local request/response for bounded observation caches, not a broadcast.
pub const ANNOUNCE_OBSERVED: u64 = 3;
/// Local request/response for bounded DMesh NAN Follow-up receipts.
pub const ANNOUNCE_FOLLOWUPS_OBSERVED: u64 = 4;
/// Local request/response for the unified per-peer discovery observation
/// list. Unlike [`ANNOUNCE_OBSERVED`], entries may be provisional radio peers
/// without a decoded DMesh announce identity.
pub const ANNOUNCE_DEVICES_OBSERVED: u64 = 9;
/// Ask this observer to perform one active discovery pass on every medium it
/// owns, then return promptly once the work has been scheduled.
pub const ANNOUNCE_DISCOVERY_ACTIVE: u64 = 10;
/// Ask a local NAN-capable observer to send one directed wake Subscribe for a
/// sleepy peer.  The emitted over-the-air Service Info remains the canonical
/// `control.transport.set { mode: sta, wake_target }` record so the target
/// has one profile parser and one target-admission rule on every bearer.
pub const ANNOUNCE_NAN_WAKEUP: u64 = 11;
pub const ANNOUNCE_NAN_PAIR_WAKEUP: u64 = 12;
/// Transition markers use the same presence schema so every bearer can carry
/// timing evidence without inventing a UART-only event format.
pub const ANNOUNCE_TRANSITION_BEGIN: u64 = 5;
pub const ANNOUNCE_SLEEP_PENDING: u64 = 6;
pub const ANNOUNCE_TRANSITION_COMPLETE: u64 = 7;
pub const ANNOUNCE_WAKE: u64 = 8;

const FIELD_DEVICE_ID: u64 = 1;
const FIELD_UPTIME_SECS: u64 = 2;
/// Optional producer class for discovery-driven control-plane selection.
/// `0` deliberately means legacy/unknown so existing records remain valid.
pub const FIELD_DEVICE_CLASS: u64 = 7;
/// Optional supported probe-feature bit set. `0` means unspecified so the
/// control plane uses a local descriptor override or declines capability-dependent rows.
pub const FIELD_PROBE_CAPABILITIES: u64 = 8;

/// Capabilities declared by a device announce or descriptor, rather than
/// inferred from a board name.
pub const PROBE_CAP_NAN: u16 = 1 << 0;
pub const PROBE_CAP_NOW: u16 = 1 << 1;
pub const PROBE_CAP_STA: u16 = 1 << 2;
pub const PROBE_CAP_AP: u16 = 1 << 3;
pub const PROBE_CAP_UDP6: u16 = 1 << 4;
pub const DEVICE_CLASS_UNKNOWN: u8 = 0;
/// Historical generic ESP value. Old firmware used this for every ESP family,
/// so it remains an ESP radio class but cannot select a firmware artifact.
pub const DEVICE_CLASS_ESP: u8 = 1;
pub const DEVICE_CLASS_HOST: u8 = 2;
pub const DEVICE_CLASS_ANDROID: u8 = 3;
/// Classic Xtensa ESP32.
pub const DEVICE_CLASS_ESP32: u8 = 4;
/// RISC-V ESP32-C6.
pub const DEVICE_CLASS_ESP32C6: u8 = 5;
/// Xtensa ESP32-S3.
pub const DEVICE_CLASS_ESP32S3: u8 = 6;

/// True when a signed announce identifies a flashable ESP family.
pub const fn is_esp_device_class(device_class: u8) -> bool {
    matches!(
        device_class,
        DEVICE_CLASS_ESP | DEVICE_CLASS_ESP32 | DEVICE_CLASS_ESP32C6 | DEVICE_CLASS_ESP32S3
    )
}

/// Immutable artifact CPU selector for a concrete signed ESP class.
pub const fn flash_cpu_for_device_class(device_class: u8) -> Option<u8> {
    match device_class {
        DEVICE_CLASS_ESP32 => Some(0),
        DEVICE_CLASS_ESP32S3 => Some(9),
        DEVICE_CLASS_ESP32C6 => Some(13),
        _ => None,
    }
}

/// Stable human/CLI spelling for the producer family carried in an announce.
pub const fn device_class_name(device_class: u8) -> &'static str {
    match device_class {
        DEVICE_CLASS_ESP => "esp-legacy",
        DEVICE_CLASS_ESP32 => "esp32",
        DEVICE_CLASS_ESP32C6 => "esp32c6",
        DEVICE_CLASS_ESP32S3 => "esp32s3",
        DEVICE_CLASS_HOST => "host",
        DEVICE_CLASS_ANDROID => "android",
        _ => "unknown",
    }
}
/// Optional compressed SEC1 P-256 public key in the announce CBOR body. This
/// is not an envelope key. It is retained temporarily for signed announces;
/// the intended compact form is a VIP/identity-hint-only announce, with the
/// public key retrieved in a directed Follow-up when the receiver lacks it.
pub const FIELD_PUBLIC_KEY: u64 = 5;
/// Optional fixed-width raw signature over [`signing_bytes`].
pub const FIELD_SIGNATURE: u64 = 6;
/// Optional short human-facing display name. It is not an identity claim;
/// certificates will later supply a verified FQDN.
pub const FIELD_DEVICE_NAME: u64 = 9;
/// Optional current STA network name. This is discovery routing metadata, not
/// an identity or trust assertion. It lets two peers explicitly select their
/// common UDP6 bearer instead of guessing from a NAN observation.
pub const FIELD_NETWORK_NAME: u64 = 10;
/// Optional IPv6 link-local endpoint for the active STA bearer.  This is
/// routing metadata only; a scoped interface is still required by the local
/// sender when it uses the address.
pub const FIELD_STA_LINK_LOCAL_V6: u64 = 11;
/// Current Wi-Fi channel for the announcing radio. This is routing metadata:
/// a receiver uses it to decide whether channel-bound NAN/NOW is relevant,
/// while a shared STA/AP network still selects UDP6.
pub const FIELD_WIFI_CHANNEL: u64 = 13;
/// UDP/QUIC listener port for the advertised IPv6 endpoint. The source
/// address and scope come from the received multicast datagram; this field
/// distinguishes co-located services such as lmesh (3337) and lmesh-wifi
/// (3336) without inventing a second host identity.
pub const FIELD_UDP_PORT: u64 = 14;
/// IPv6 link-local address paired with [`FIELD_UDP_PORT`]. The receiver keeps
/// its own interface scope as ingress metadata; it is never serialized.
pub const FIELD_UDP_LINK_LOCAL_V6: u64 = 15;
/// Optional DNS suffix paired with the compact device label. The two fields
/// avoid bloating NAN Service Info while still allowing an FQDN identity.
pub const FIELD_DEVICE_DOMAIN: u64 = 16;
/// Optional running-image marker. Absence means the normal Main/runtime image;
/// only Recovery emits the canonical boolean `true`. Keeping Main implicit
/// preserves its existing signed announce size byte-for-byte.
pub const FIELD_RECOVERY: u64 = 17;
const MAX_DEVICE_ID: usize = 16;
pub const MAX_PUBLIC_KEY: usize = 128;
pub const SIGNATURE_LEN: usize = 64;
pub const MAX_DEVICE_NAME: usize = 8;
pub const MAX_DEVICE_DOMAIN: usize = 16;
pub const MAX_NETWORK_NAME: usize = 32;

/// Number of SHA-256 prefix bytes used as the compact cross-bearer identity
/// hint.
///
/// NAN announcements carry `SHA-256(public_key)[..IDENTITY_HINT_LEN]`. VIP6
/// copies exactly those same bytes into its low 64 bits; neither uses a digest
/// suffix. This invariant lets a NAN receipt correlate with a UDP announce
/// without exposing an implementation-specific device ID to users.
pub const IDENTITY_HINT_LEN: usize = 8;

/// Compact SHA-256 prefix shared verbatim by NAN observations and the low 64
/// bits of the virtual IPv6 address. This is the future always-present
/// identity material when public keys move out of broadcasts and into directed
/// Follow-up key retrieval.
pub fn identity_hint(public_key: &[u8]) -> Option<[u8; IDENTITY_HINT_LEN]> {
    if public_key.is_empty() {
        return None;
    }
    let digest = Sha256::digest(public_key);
    let mut hint = [0u8; IDENTITY_HINT_LEN];
    hint.copy_from_slice(&digest[..IDENTITY_HINT_LEN]);
    Some(hint)
}

/// Reconstruct a VIP6 from the compact NAN identity hint.
pub fn virtual_ip6_from_identity_hint(hint: &[u8]) -> Option<[u8; 16]> {
    if hint.len() != IDENTITY_HINT_LEN {
        return None;
    }
    let mut address = [0u8; 16];
    address[0] = 0xfc;
    address[8..].copy_from_slice(hint);
    Some(address)
}

/// Stable virtual IPv6 address for a public-key mesh identity.
///
/// The `fc00::/8` prefix identifies the DMesh virtual-address space; its low
/// 64 bits are the shared compact SHA-256 identity hint.
/// It is an overlay identity, not a claimed LAN address, and is therefore
/// absent for unsigned discovery observations.
pub fn virtual_ip6(public_key: &[u8]) -> Option<[u8; 16]> {
    virtual_ip6_from_identity_hint(&identity_hint(public_key)?)
}

/// Bounded presence information common to every radio bearer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Announce {
    /// Presence/lifecycle event. `BOOT` and `DISCOVERY` mean the producer is
    /// present; the transition values bracket ESP sleep/wake work. It is not
    /// a bearer or discovery-method selector. ESP, Linux, and Android all
    /// populate it. Example: an ESP emits `BOOT` after reset and
    /// `SLEEP_PENDING` before planned sleep.
    pub kind: u64,
    /// Stable compact SHA-256 prefix of `public_key`, also carried by short
    /// NAN/NOW observations and used in the virtual IPv6 address. It is not a
    /// second identity key. Long-term, this is the broadcast identity and a
    /// receiver fetches an unknown public key through a directed Follow-up.
    /// Example: the same eight bytes correlate a NAN receipt and UDP6 record.
    pub device_id: [u8; MAX_DEVICE_ID],
    pub device_id_len: u8,
    /// ESP uses its running timer; Linux/Android use their announce/runtime
    /// clock. Receivers treat it as producer-relative only. Example: a lower
    /// value after a prior observation indicates an ESP reboot.
    pub uptime_secs: u32,
    /// ESP and Linux populate their producer class/capabilities; Android may
    /// leave both at the backwards-compatible unknown/zero values. Example:
    /// `DEVICE_CLASS_ESP` rules out an Android-only probe row.
    pub device_class: u8,
    /// Shared `probe::PROBE_CAP_*` capability set, or zero for legacy peers.
    /// Example: `PROBE_CAP_NOW` permits an ESP-NOW probe to be scheduled.
    pub probe_capabilities: u16,
    /// Compressed SEC1 P-256 public key, encoded once as CBOR field 5 inside
    /// this announce—not separately in the tagged envelope. The signature
    /// covers a transient canonical CBOR form containing this field and
    /// omitting only the signature itself. This layout may change to a normal
    /// signed envelope with key/signature outside the announce body. Future
    /// size reduction: omit both key and broadcast signature; retain the
    /// identity hint and fetch an unknown key through a directed Follow-up.
    /// Example: a Linux receiver verifies a current broadcast with this SEC1
    /// point before caching it.
    pub public_key: [u8; MAX_PUBLIC_KEY],
    pub public_key_len: u8,
    /// P1363 ECDSA P-256 signature over [`signing_bytes`]. Current ESP,
    /// Linux, and Android populate it with their local private key. Example:
    /// its matching public key validates a received UDP6 announce.
    pub signature: [u8; SIGNATURE_LEN],
    pub signature_len: u8,
    /// ESP populates the catalog provisioned label; Linux uses a compact
    /// hostname; Android currently leaves it absent. Example: `e6` combines
    /// with `test.webinf.info` as display name `e6.test.webinf.info`.
    pub device_name: [u8; MAX_DEVICE_NAME],
    pub device_name_len: u8,
    /// ESP loads its provisioned suffix; Linux and Android populate it from
    /// `DMESH_DISCOVERY_DOMAIN` when set. Example: `test.webinf.info` pairs
    /// with the provisioned ESP label `e6`.
    pub device_domain: [u8; MAX_DEVICE_DOMAIN],
    pub device_domain_len: u8,
    /// Current associated Wi-Fi SSID, when the platform can obtain it. It is
    /// routing metadata only, never an identity or trust assertion. Example:
    /// peers both on `lab-wifi` may select their common UDP6 bearer.
    pub network_name: [u8; MAX_NETWORK_NAME],
    pub network_name_len: u8,
    /// ESP reports the current radio channel; Linux and Android currently omit
    /// it because their announced UDP link is interface-scoped instead.
    /// Example: a NOW receiver can determine whether channel 6 is usable.
    pub wifi_channel: u8,
    /// ESP reports the active STA endpoint; Android reports the multicast
    /// interface endpoint. Linux currently uses `udp_link_local_v6` instead.
    /// Example: an ESP STA peer provides `fe80::...` for a directed reply.
    pub sta_link_local_v6: [u8; 16],
    pub sta_link_local_v6_present: bool,
    /// Linux and Android advertise their UDP listener and interface endpoint;
    /// ESP currently omits this until its UDP control listener is exposed.
    /// Example: port 3336 distinguishes `lmesh-wifi` from another local
    /// service sharing the same link-local address.
    pub udp_port: u16,
    /// IPv6 link-local address paired with `udp_port`; the receiver retains
    /// its ingress interface scope. Example: Android advertises its Wi-Fi
    /// address without serializing Android's interface name.
    pub udp_link_local_v6: [u8; 16],
    pub udp_link_local_v6_present: bool,
    /// True only when the responder is the restricted Recovery image. Main,
    /// Android, and host producers omit this optional field.
    pub recovery: bool,
}

/// Volatile, unsigned local-radio facts carried alongside a signed discovery
/// announce. These are deliberately outside the signed announce fields: NAN
/// cluster selection and local observation counts change far more often than
/// the cached identity/transport announce and must not trigger re-signing.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DiscoveryFacts {
    /// Last three bytes of the selected NAN cluster BSSID, when one exists.
    pub nan_cluster_suffix: Option<[u8; 3]>,
    /// Local count of received DMesh NAN Service-Info observations.
    pub nan_service_observations: u16,
    /// Local count of currently visible NAN peers/nodes.
    pub nan_visible_nodes: u16,
}

/// Typed entry in a local announce-observation cache.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObservedAnnounce<'a> {
    pub device_id: &'a [u8],
    pub source_mac: [u8; 6],
    pub source_ip: &'a [u8],
    pub uptime_secs: u32,
    pub kind: u8,
    pub last_seen_ms: u32,
}

/// Small fixed diagnostic view of a received directed NAN Follow-up. Payload
/// bytes remain in the local bounded cache; the response carries a hash/size
/// so ten receipts fit in the common 1100-byte transport MTU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObservedFollowup {
    pub source: [u8; 6],
    pub target: [u8; 6],
    pub msg_type: u8,
    pub seq: u16,
    pub payload_len: u16,
    pub payload_hash: u32,
    pub last_seen_ms: u32,
}

/// Compact, bearer-neutral device-list observation. `device_id` is empty when
/// the adapter has only a provisional radio peer. `peer` remains local
/// adapter state for correlation/reply routing; it is intentionally not
/// encoded in the presentation response because platform peer handles are
/// not interchangeable DMesh identities.  `available_fields` is accompanied
/// on the wire by its explicit complement, so a compact firmware response
/// has the same "unavailable, not zero" meaning as Android/Linux JSON.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ObservedDevice<'a> {
    pub device_id: &'a [u8],
    pub peer: [u8; 6],
    pub bssid: Option<[u8; 6]>,
    /// Receiver-side channel at which the adapter captured the observation.
    /// It is omitted when the adapter cannot report one.
    pub channel: Option<u8>,
    pub available_fields: u32,
    pub first_seen_ms: u32,
    pub last_seen_ms: u32,
    pub packets: u32,
    pub active_publish_rx: u32,
    pub active_subscribe_rx: u32,
    pub followup_rx: u32,
    pub last_kind: u8,
    pub last_payload_len: u16,
    pub last_payload_hash: u32,
    /// Optional device attributes (field tags 16 and up), for a host or Android
    /// that has the announce: the bearer this row's observation came from, and
    /// what the device announced. Firmware rows leave them absent.
    pub bearer: Option<&'a str>,
    pub rssi_dbm: Option<i16>,
    pub name: Option<&'a str>,
    pub vip6: Option<[u8; 16]>,
    pub device_class: Option<u8>,
    pub probe_capabilities: Option<u16>,
    pub authenticated: Option<bool>,
    pub uptime_secs: Option<u32>,
    pub udp_endpoint: Option<&'a str>,
    pub network_name: Option<&'a str>,
}

/// Owned form of one canonical `discovery.nodes` row. Bearer adapters and
/// presentation layers use this after the response buffer has gone away.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ObservedDeviceOwned {
    pub device_id: Vec<u8>,
    pub peer: Option<[u8; 6]>,
    pub bssid: Option<[u8; 6]>,
    pub channel: Option<u8>,
    pub available_fields: u32,
    pub unavailable_fields: u32,
    pub first_seen_ms: u32,
    pub last_seen_ms: u32,
    pub packets: u32,
    pub active_publish_rx: u32,
    pub active_subscribe_rx: u32,
    pub followup_rx: u32,
    pub last_kind: u8,
    pub last_payload_len: u16,
    pub last_payload_hash: u32,
    pub bearer: Option<String>,
    pub rssi_dbm: Option<i16>,
    pub name: Option<String>,
    pub vip6: Option<[u8; 16]>,
    pub device_class: Option<u8>,
    pub probe_capabilities: Option<u16>,
    pub authenticated: Option<bool>,
    pub uptime_secs: Option<u32>,
    pub udp_endpoint: Option<String>,
    pub network_name: Option<String>,
}

impl Announce {
    pub const fn discovery(
        device_id: [u8; MAX_DEVICE_ID],
        device_id_len: u8,
        uptime_secs: u32,
    ) -> Self {
        Self {
            kind: ANNOUNCE_DISCOVERY,
            device_id,
            device_id_len,
            uptime_secs,
            device_class: DEVICE_CLASS_UNKNOWN,
            probe_capabilities: 0,
            public_key: [0; MAX_PUBLIC_KEY],
            public_key_len: 0,
            signature: [0; SIGNATURE_LEN],
            signature_len: 0,
            device_name: [0; MAX_DEVICE_NAME],
            device_name_len: 0,
            device_domain: [0; MAX_DEVICE_DOMAIN],
            device_domain_len: 0,
            network_name: [0; MAX_NETWORK_NAME],
            network_name_len: 0,
            wifi_channel: 0,
            sta_link_local_v6: [0; 16],
            sta_link_local_v6_present: false,
            udp_port: 0,
            udp_link_local_v6: [0; 16],
            udp_link_local_v6_present: false,
            recovery: false,
        }
    }

    pub fn device_id(&self) -> &[u8] {
        &self.device_id[..usize::from(self.device_id_len).min(MAX_DEVICE_ID)]
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key[..usize::from(self.public_key_len).min(MAX_PUBLIC_KEY)]
    }

    pub fn signature(&self) -> &[u8] {
        &self.signature[..usize::from(self.signature_len).min(SIGNATURE_LEN)]
    }

    pub fn device_name(&self) -> Option<&str> {
        core::str::from_utf8(
            &self.device_name[..usize::from(self.device_name_len).min(MAX_DEVICE_NAME)],
        )
        .ok()
        .filter(|name| !name.is_empty())
    }

    pub fn device_domain(&self) -> Option<&str> {
        core::str::from_utf8(
            &self.device_domain[..usize::from(self.device_domain_len).min(MAX_DEVICE_DOMAIN)],
        )
        .ok()
        .filter(|domain| !domain.is_empty())
    }

    pub fn network_name(&self) -> Option<&str> {
        core::str::from_utf8(
            &self.network_name[..usize::from(self.network_name_len).min(MAX_NETWORK_NAME)],
        )
        .ok()
        .filter(|name| !name.is_empty())
    }

    pub fn sta_link_local_v6(&self) -> Option<[u8; 16]> {
        self.sta_link_local_v6_present
            .then_some(self.sta_link_local_v6)
    }

    pub fn set_sta_link_local_v6(&mut self, address: [u8; 16]) {
        self.sta_link_local_v6 = address;
        self.sta_link_local_v6_present = true;
    }

    /// Advertise a normal UDP/QUIC listener. The port is meaningful only
    /// together with a received UDP6 source address and network name.
    pub fn set_udp_port(&mut self, port: u16) {
        self.udp_port = port;
    }

    /// Set the IPv6 address paired with [`Self::udp_port`]. It deliberately
    /// excludes a scope/interface: scope is chosen by each receiver.
    pub fn set_udp_link_local_v6(&mut self, address: [u8; 16]) {
        self.udp_link_local_v6 = address;
        self.udp_link_local_v6_present = true;
    }

    pub fn udp_link_local_v6(&self) -> Option<[u8; 16]> {
        self.udp_link_local_v6_present
            .then_some(self.udp_link_local_v6)
    }

    pub fn has_identity(&self) -> bool {
        !self.public_key().is_empty() && !self.signature().is_empty()
    }

    /// Attach optional discovery-only selection metadata.  It is not a trust
    /// assertion: signed hosts still require their existing key/signature and
    /// unsigned records remain hints until the control exchange succeeds.
    pub fn set_probe_descriptor(&mut self, device_class: u8, probe_capabilities: u16) {
        self.device_class = device_class;
        self.probe_capabilities = probe_capabilities;
    }

    /// Attach a host/Android public key before calculating its signature.
    pub fn set_public_key(&mut self, public_key: &[u8]) -> bool {
        if public_key.is_empty() || public_key.len() > MAX_PUBLIC_KEY {
            return false;
        }
        self.public_key.fill(0);
        self.public_key[..public_key.len()].copy_from_slice(public_key);
        self.public_key_len = public_key.len() as u8;
        true
    }

    pub fn set_signature(&mut self, signature: &[u8]) -> bool {
        if signature.len() != SIGNATURE_LEN {
            return false;
        }
        self.signature.copy_from_slice(signature);
        self.signature_len = SIGNATURE_LEN as u8;
        true
    }

    /// Set bounded UI metadata. It must never be used for authorization or
    /// peer identity.
    pub fn set_device_name(&mut self, name: &str) -> bool {
        if name.is_empty() || name.len() > MAX_DEVICE_NAME {
            return false;
        }
        self.device_name.fill(0);
        self.device_name[..name.len()].copy_from_slice(name.as_bytes());
        self.device_name_len = name.len() as u8;
        true
    }

    /// Set the bounded suffix paired with [`Self::device_name`]. It is display
    /// metadata carried in the same signed announce, not an authorization
    /// domain.
    pub fn set_device_domain(&mut self, domain: &str) -> bool {
        if domain.is_empty() || domain.len() > MAX_DEVICE_DOMAIN {
            return false;
        }
        self.device_domain.fill(0);
        self.device_domain[..domain.len()].copy_from_slice(domain.as_bytes());
        self.device_domain_len = domain.len() as u8;
        true
    }

    /// Set current local-link routing metadata. This may be omitted whenever
    /// the platform cannot establish a STA attachment or reveal its SSID.
    pub fn set_network_name(&mut self, name: &str) -> bool {
        if name.is_empty() || name.len() > MAX_NETWORK_NAME {
            return false;
        }
        self.network_name.fill(0);
        self.network_name[..name.len()].copy_from_slice(name.as_bytes());
        self.network_name_len = name.len() as u8;
        true
    }

    /// Set the current Wi-Fi channel. Zero clears an unavailable channel.
    pub fn set_wifi_channel(&mut self, channel: u8) -> bool {
        if channel != 0 && !(1..=13).contains(&channel) {
            return false;
        }
        self.wifi_channel = channel;
        true
    }
}

/// Encode one unsolicited announce into the common direct-record envelope.
///
/// The same signed record is used by every bearer. For a selected-neighbor
/// reply use [`encode_discovery_response`] so the requester can correlate it
/// without inventing a ping or boot-identity record.
pub fn encode(announce: Announce, out: &mut [u8]) -> Option<usize> {
    encode_inner(announce, true, None, out)
}

/// Encode an empty directed-discovery request.
///
/// The physical bearer selects the peer; the CBOR envelope deliberately has
/// no `to` field because the same bytes also travel in UART and NAN follow-up
/// paths. A valid response is a signed [`ANNOUNCE_DISCOVERY`] record with this
/// request ID, encoded by [`encode_discovery_response`].
pub fn encode_discovery_request(id: u64, out: &mut [u8]) -> Option<usize> {
    let mut e = Encoder::from_slice(out);
    e.begin_tagged().ok()?;
    e.uint(1).ok()?;
    e.uint(ANNOUNCE_COMPONENT).ok()?;
    e.uint(2).ok()?;
    e.uint(ANNOUNCE_DISCOVERY).ok()?;
    e.uint(3).ok()?;
    e.uint(id).ok()?;
    e.uint(5).ok()?;
    e.begin_tagged().ok()?;
    e.end().ok()?;
    e.end().ok()?;
    Some(e.len())
}

/// True only for a canonical directed-discovery request.
pub fn discovery_request_id(packet: &[u8]) -> Option<u64> {
    let record = decode(packet)?;
    if record.to.is_some()
        || record.component != Some(Name::Tag(ANNOUNCE_COMPONENT))
        || record.method != Some(Name::Tag(ANNOUNCE_DISCOVERY))
    {
        return None;
    }
    let id = record.id?;
    let mut fields = Decoder::new(record.fields?);
    fields.begin_tagged_or_map().ok()?;
    if !fields.at_container_end() || !fields.is_finished() {
        return None;
    }
    Some(id)
}

/// Encode a correlated signed response to [`encode_discovery_request`].
///
/// Only the discovery announce kind can be used as a directed reply. This
/// keeps unsolicited and directed discovery one record type rather than
/// preserving a parallel boot/ping identity protocol.
pub fn encode_discovery_response(announce: Announce, id: u64, out: &mut [u8]) -> Option<usize> {
    if announce.kind != ANNOUNCE_DISCOVERY {
        return None;
    }
    encode_inner(announce, true, Some(id), out)
}

/// Pair an already signed discovery record with volatile local-radio facts.
///
/// The signed `fields` value is copied byte-for-byte, so receivers can verify
/// the same cached announce while operators still get current NAN state from
/// UDP multicast and its directed discovery replies.
pub fn encode_with_discovery_facts(
    packet: &[u8],
    facts: DiscoveryFacts,
    out: &mut [u8],
) -> Option<usize> {
    let record = decode(packet)?;
    if record.to.is_some()
        || record.params.is_some()
        || record.result.is_some()
        || record.error.is_some()
        || record.data.is_some()
        || record.extensions.is_some()
        || decode_record(record)?.kind != ANNOUNCE_DISCOVERY
    {
        return None;
    }
    let component = match record.component? {
        Name::Tag(value) => value,
        _ => return None,
    };
    let method = match record.method? {
        Name::Tag(value) => value,
        _ => return None,
    };
    let fields = record.fields?;
    let mut e = Encoder::from_slice(out);
    e.begin_tagged().ok()?;
    e.uint(1).ok()?;
    e.uint(component).ok()?;
    e.uint(2).ok()?;
    e.uint(method).ok()?;
    if let Some(id) = record.id {
        e.uint(3).ok()?;
        e.uint(id).ok()?;
    }
    e.uint(5).ok()?;
    e.encoded_value(fields).ok()?;
    e.uint(11).ok()?;
    e.begin_tagged().ok()?;
    if let Some(suffix) = facts.nan_cluster_suffix {
        e.uint(1).ok()?;
        e.bytes(&suffix).ok()?;
    }
    e.uint(2).ok()?;
    e.uint(u64::from(facts.nan_service_observations)).ok()?;
    e.uint(3).ok()?;
    e.uint(u64::from(facts.nan_visible_nodes)).ok()?;
    e.end().ok()?;
    e.end().ok()?;
    Some(e.len())
}

/// Decode optional local-radio discovery facts. Absence is normal for older
/// peers and means unavailable, never zero.
pub fn discovery_facts(record: Record<'_>) -> Option<DiscoveryFacts> {
    let encoded = record.extensions?;
    let mut d = Decoder::new(encoded);
    d.begin_tagged_or_map().ok()?;
    let mut facts = DiscoveryFacts::default();
    let mut services = false;
    let mut nodes = false;
    while !d.at_container_end() {
        match d.uint().ok()? {
            1 if facts.nan_cluster_suffix.is_none() => {
                facts.nan_cluster_suffix = Some(d.bytes().ok()?.try_into().ok()?);
            }
            2 if !services => {
                facts.nan_service_observations = u16::try_from(d.uint().ok()?).ok()?;
                services = true;
            }
            3 if !nodes => {
                facts.nan_visible_nodes = u16::try_from(d.uint().ok()?).ok()?;
                nodes = true;
            }
            _ => return None,
        }
    }
    (services && nodes && d.is_finished()).then_some(facts)
}

/// Transient canonical CBOR bytes signed by an identified announce. They
/// include the public-key field but omit the signature field itself; only
/// [`encode`] emits the final key-plus-signature wire record.
pub fn signing_bytes(announce: Announce, out: &mut [u8]) -> Option<usize> {
    if announce.public_key_len == 0 {
        None
    } else {
        encode_inner(announce, false, None, out)
    }
}

fn encode_inner(
    announce: Announce,
    include_signature: bool,
    id: Option<u64>,
    out: &mut [u8],
) -> Option<usize> {
    let device_id = announce.device_id();
    if device_id.is_empty() {
        return None;
    }
    let has_key = !announce.public_key().is_empty();
    let supplied_signature = !announce.signature().is_empty();
    let has_name = announce.device_name().is_some();
    let has_domain = announce.device_domain().is_some();
    let has_network_name = announce.network_name().is_some();
    let has_wifi_channel = announce.wifi_channel != 0;
    let has_sta_link_local_v6 = announce.sta_link_local_v6_present;
    let has_udp_port = announce.udp_port != 0;
    let has_udp_link_local_v6 = announce.udp_link_local_v6_present;
    // A port is an override, not a prerequisite for advertising a UDP path.
    // The receiver knows the default service port for the announced device
    // class; requiring it here made every default-port ESP path invisible.
    if has_udp_port && !has_udp_link_local_v6 {
        return None;
    }
    // Canonical signing bytes deliberately omit field 6 even after a
    // signature has been attached. Only the full wire form requires key and
    // signature to appear together; otherwise verification of a decoded
    // signed announce can never reconstruct the signed bytes.
    if (include_signature && supplied_signature != has_key)
        || (!include_signature && supplied_signature && !has_key)
    {
        return None;
    }
    let has_signature = include_signature && supplied_signature;
    let mut e = Encoder::from_slice(out);
    e.begin_tagged().ok()?;
    e.uint(1).ok()?;
    e.uint(ANNOUNCE_COMPONENT).ok()?;
    e.uint(2).ok()?;
    e.uint(announce.kind).ok()?;
    if let Some(id) = id {
        e.uint(3).ok()?;
        e.uint(id).ok()?;
    }
    e.uint(5).ok()?;
    let has_descriptor =
        announce.device_class != DEVICE_CLASS_UNKNOWN || announce.probe_capabilities != 0;
    e.begin_tagged().ok()?;
    e.uint(FIELD_DEVICE_ID).ok()?;
    e.bytes(device_id).ok()?;
    e.uint(FIELD_UPTIME_SECS).ok()?;
    e.uint(u64::from(announce.uptime_secs)).ok()?;
    if has_key {
        e.uint(FIELD_PUBLIC_KEY).ok()?;
        e.bytes(announce.public_key()).ok()?;
    }
    if has_signature {
        e.uint(FIELD_SIGNATURE).ok()?;
        e.bytes(announce.signature()).ok()?;
    }
    if has_descriptor {
        e.uint(FIELD_DEVICE_CLASS).ok()?;
        e.uint(u64::from(announce.device_class)).ok()?;
        e.uint(FIELD_PROBE_CAPABILITIES).ok()?;
        e.uint(u64::from(announce.probe_capabilities)).ok()?;
    }
    if has_name {
        e.uint(FIELD_DEVICE_NAME).ok()?;
        e.bytes(announce.device_name().expect("checked above").as_bytes()).ok()?;
    }
    if has_network_name {
        e.uint(FIELD_NETWORK_NAME).ok()?;
        e.bytes(announce.network_name().expect("checked above").as_bytes()).ok()?;
    }
    if has_sta_link_local_v6 {
        e.uint(FIELD_STA_LINK_LOCAL_V6).ok()?;
        e.bytes(&announce.sta_link_local_v6).ok()?;
    }
    if has_wifi_channel {
        e.uint(FIELD_WIFI_CHANNEL).ok()?;
        e.uint(u64::from(announce.wifi_channel)).ok()?;
    }
    if has_udp_port {
        e.uint(FIELD_UDP_PORT).ok()?;
        e.uint(u64::from(announce.udp_port)).ok()?;
    }
    if has_udp_link_local_v6 {
        e.uint(FIELD_UDP_LINK_LOCAL_V6).ok()?;
        e.bytes(&announce.udp_link_local_v6).ok()?;
    }
    if has_domain {
        e.uint(FIELD_DEVICE_DOMAIN).ok()?;
        e.bytes(announce.device_domain().expect("checked above").as_bytes()).ok()?;
    }
    if announce.recovery {
        e.uint(FIELD_RECOVERY).ok()?;
        e.bool(true).ok()?;
    }
    e.end().ok()?;
    e.end().ok()?;
    Some(e.len())
}

/// Decode a local announce. Directed records are not presence broadcasts.
pub fn decode_announce(packet: &[u8]) -> Option<Announce> {
    let record = decode(packet)?;
    (record.to.is_none())
        .then(|| decode_record(record))
        .flatten()
}

/// True only for the canonical empty observation-list request.
pub fn is_observed_request(packet: &[u8]) -> bool {
    is_empty_observation_request(packet, ANNOUNCE_OBSERVED)
}

/// True only for the canonical empty Follow-up receipt-list request.
pub fn is_followups_observed_request(packet: &[u8]) -> bool {
    is_empty_observation_request(packet, ANNOUNCE_FOLLOWUPS_OBSERVED)
}

/// True only for the canonical unified device-observation request.
pub fn is_devices_observed_request(packet: &[u8]) -> bool {
    let Some(record)=decode(packet) else {return false;};
    record.to.is_none() && record.params.is_none()
        && record.component==Some(Name::Tag(ANNOUNCE_COMPONENT))
        && record.method==Some(Name::Tag(ANNOUNCE_DEVICES_OBSERVED))
        && crate::discovery_nodes::Options::decode(record.fields).is_some()
}

fn is_empty_observation_request(packet: &[u8], method: u64) -> bool {
    let Some(record) = decode(packet) else {
        return false;
    };
    if record.to.is_some()
        || record.component != Some(Name::Tag(ANNOUNCE_COMPONENT))
        || record.method != Some(Name::Tag(method))
    {
        return false;
    }
    // A normal QUIC request has a correlation id and uses the common empty
    // tagged envelope, which omits fields entirely. The older direct form
    // carries `{5:{}}`; retain support for it, but do not reject the canonical
    // stream request merely because it has no fields.
    let Some(fields) = record.fields else {
        return record.params.is_none();
    };
    let mut fields = Decoder::new(fields);
    fields.begin_tagged_or_map().is_ok() && fields.at_container_end() && fields.is_finished()
}

/// Encode the empty, bearer-neutral observation-list request.
pub fn encode_observed_request(out: &mut [u8]) -> Option<usize> {
    encode_empty_observation_request(ANNOUNCE_OBSERVED, out)
}

/// Encode the empty, bearer-neutral Follow-up receipt request.
pub fn encode_followups_observed_request(out: &mut [u8]) -> Option<usize> {
    encode_empty_observation_request(ANNOUNCE_FOLLOWUPS_OBSERVED, out)
}

/// Encode the empty request for the common `discovery.nodes` observation facts.
pub fn encode_devices_observed_request(out: &mut [u8]) -> Option<usize> {
    encode_empty_observation_request(ANNOUNCE_DEVICES_OBSERVED, out)
}

/// Encode the local controller action `nan.wakeup {to: MAC}`.  This does not
/// travel to the sleepy peer directly: an Android, ESP32, or host observer
/// consumes it and emits the established targeted active-Subscribe payload.
pub fn encode_nan_wakeup_request(target: [u8; 6], id: u64, out: &mut [u8]) -> Option<usize> {
    encode_nan_target_request(ANNOUNCE_NAN_WAKEUP, target, id, out)
}

/// Queue a target-checked NAN invitation that only an unpaired ESP32 may admit.
pub fn encode_nan_pair_wakeup_request(target: [u8; 6], id: u64, out: &mut [u8]) -> Option<usize> {
    encode_nan_target_request(ANNOUNCE_NAN_PAIR_WAKEUP, target, id, out)
}

fn encode_nan_target_request(
    method: u64,
    target: [u8; 6],
    id: u64,
    out: &mut [u8],
) -> Option<usize> {
    let mut e = Encoder::from_slice(out);
    e.begin_tagged().ok()?;
    e.uint(1).ok()?;
    e.uint(ANNOUNCE_COMPONENT).ok()?;
    e.uint(2).ok()?;
    e.uint(method).ok()?;
    e.uint(3).ok()?;
    e.uint(id).ok()?;
    e.uint(5).ok()?;
    e.begin_tagged().ok()?;
    e.uint(1).ok()?;
    e.bytes(&target).ok()?;
    e.end().ok()?;
    e.end().ok()?;
    Some(e.len())
}

/// Decode the local controller action `nan.wakeup {to: MAC}`.
pub fn decode_nan_wakeup_request(record: Record<'_>) -> Option<[u8; 6]> {
    decode_nan_target_request(record, ANNOUNCE_NAN_WAKEUP)
}

pub fn decode_nan_pair_wakeup_request(record: Record<'_>) -> Option<[u8; 6]> {
    decode_nan_target_request(record, ANNOUNCE_NAN_PAIR_WAKEUP)
}

fn decode_nan_target_request(record: Record<'_>, method: u64) -> Option<[u8; 6]> {
    if record.to.is_some()
        || record.component != Some(Name::Tag(ANNOUNCE_COMPONENT))
        || record.method != Some(Name::Tag(method))
    {
        return None;
    }
    let mut d = Decoder::new(record.fields?);
    d.begin_tagged_or_map().ok()?;
    let mut target = None;
    while !d.at_container_end() {
        match d.uint().ok()? {
            1 if target.is_none() => {
                let raw = d.bytes().ok()?;
                target = Some(if raw.len() == 6 {
                    raw.try_into().ok()?
                } else {
                    parse_mac_text(core::str::from_utf8(raw).ok()?)?
                });
            }
            _ => return None,
        }
    }
    d.is_finished().then_some(target?)
}

fn parse_mac_text(value: &str) -> Option<[u8; 6]> {
    let compact = value.replace([':', '-'], "");
    if compact.len() != 12 {
        return None;
    }
    let mut target = [0u8; 6];
    for (index, byte) in target.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&compact[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(target)
}

fn encode_empty_observation_request(method: u64, out: &mut [u8]) -> Option<usize> {
    let mut e = Encoder::from_slice(out);
    e.begin_tagged().ok()?;
    e.uint(1).ok()?;
    e.uint(ANNOUNCE_COMPONENT).ok()?;
    e.uint(2).ok()?;
    e.uint(method).ok()?;
    e.uint(5).ok()?;
    e.begin_tagged().ok()?;
    e.end().ok()?;
    e.end().ok()?;
    Some(e.len())
}

/// Encode typed cache entries without allocating a per-bearer response.
pub fn encode_observed_response(entries: &[ObservedAnnounce<'_>], out: &mut [u8]) -> Option<usize> {
    let mut e = Encoder::from_slice(out);
    e.begin_tagged().ok()?;
    e.uint(1).ok()?;
    e.uint(ANNOUNCE_COMPONENT).ok()?;
    e.uint(2).ok()?;
    e.uint(ANNOUNCE_OBSERVED).ok()?;
    e.uint(5).ok()?;
    e.begin_tagged().ok()?;
    e.uint(1).ok()?;
    e.begin_list().ok()?;
    for entry in entries {
        e.begin_tagged().ok()?;
        e.uint(1).ok()?;
        e.bytes(entry.device_id).ok()?;
        e.uint(2).ok()?;
        e.bytes(&entry.source_mac).ok()?;
        e.uint(3).ok()?;
        e.bytes(entry.source_ip).ok()?;
        e.uint(4).ok()?;
        e.uint(u64::from(entry.uptime_secs)).ok()?;
        e.uint(7).ok()?;
        e.uint(u64::from(entry.kind)).ok()?;
        e.uint(8).ok()?;
        e.uint(u64::from(entry.last_seen_ms)).ok()?;
        e.end().ok()?;
    }
    e.end().ok()?;
    e.end().ok()?;
    e.end().ok()?;
    Some(e.len())
}

/// Encode bounded Follow-up receipt metadata without exposing Wi-Fi buffers
/// or overflowing the common control MTU.
pub fn encode_followups_observed_response(
    entries: &[ObservedFollowup],
    out: &mut [u8],
) -> Option<usize> {
    let mut e = Encoder::from_slice(out);
    e.begin_tagged().ok()?;
    e.uint(1).ok()?;
    e.uint(ANNOUNCE_COMPONENT).ok()?;
    e.uint(2).ok()?;
    e.uint(ANNOUNCE_FOLLOWUPS_OBSERVED).ok()?;
    e.uint(5).ok()?;
    e.begin_tagged().ok()?;
    e.uint(1).ok()?;
    e.begin_list().ok()?;
    for entry in entries {
        e.begin_tagged().ok()?;
        e.uint(1).ok()?;
        e.bytes(&entry.source).ok()?;
        e.uint(2).ok()?;
        e.bytes(&entry.target).ok()?;
        e.uint(3).ok()?;
        e.uint(u64::from(entry.msg_type)).ok()?;
        e.uint(4).ok()?;
        e.uint(u64::from(entry.seq)).ok()?;
        e.uint(5).ok()?;
        e.uint(u64::from(entry.payload_len)).ok()?;
        e.uint(6).ok()?;
        e.uint(u64::from(entry.payload_hash)).ok()?;
        e.uint(7).ok()?;
        e.uint(u64::from(entry.last_seen_ms)).ok()?;
        e.end().ok()?;
    }
    e.end().ok()?;
    e.end().ok()?;
    e.end().ok()?;
    Some(e.len())
}

/// Encode bounded receiver observations without retaining or returning raw
/// radio frames. Optional BSSID is omitted when unavailable; its corresponding
/// bit is clear in `available_fields`.
pub fn encode_devices_observed_response(
    entries: &[ObservedDevice<'_>],
    out: &mut [u8],
) -> Option<usize> {
    let mut e = Encoder::from_slice(out);
    e.begin_tagged().ok()?;
    e.uint(1).ok()?;
    e.uint(ANNOUNCE_COMPONENT).ok()?;
    e.uint(2).ok()?;
    e.uint(ANNOUNCE_DEVICES_OBSERVED).ok()?;
    e.uint(5).ok()?;
    e.begin_tagged().ok()?;
    e.uint(1).ok()?;
    e.begin_list().ok()?;
    for entry in entries {
        e.begin_tagged().ok()?;
        e.uint(1).ok()?;
        e.bytes(entry.device_id).ok()?;
        // The receiver-local peer MAC is needed to merge observations from
        // several devices when the peer has not yet supplied a signed
        // identity hint. It is observation metadata, never an identity claim.
        e.uint(2).ok()?;
        e.bytes(&entry.peer).ok()?;
        if let Some(bssid) = entry.bssid {
            e.uint(3).ok()?;
            e.bytes(&bssid).ok()?;
        }
        e.uint(4).ok()?;
        e.uint(u64::from(entry.available_fields)).ok()?;
        e.uint(5).ok()?;
        e.uint(u64::from(entry.first_seen_ms)).ok()?;
        e.uint(6).ok()?;
        e.uint(u64::from(entry.last_seen_ms)).ok()?;
        e.uint(7).ok()?;
        e.uint(u64::from(entry.packets)).ok()?;
        e.uint(8).ok()?;
        e.uint(u64::from(entry.active_publish_rx)).ok()?;
        e.uint(9).ok()?;
        e.uint(u64::from(entry.active_subscribe_rx)).ok()?;
        e.uint(10).ok()?;
        e.uint(u64::from(entry.followup_rx)).ok()?;
        e.uint(11).ok()?;
        e.uint(u64::from(entry.last_kind)).ok()?;
        e.uint(12).ok()?;
        e.uint(u64::from(entry.last_payload_len)).ok()?;
        e.uint(13).ok()?;
        e.uint(u64::from(entry.last_payload_hash)).ok()?;
        // Keep this explicit rather than requiring a UI to know which bit
        // definitions a particular firmware image supports.  The native
        // peer itself remains deliberately absent.
        e.uint(14).ok()?;
        e.uint(u64::from(
            crate::discovery::OBSERVATION_ALL_FIELDS & !entry.available_fields,
        ))
        .ok()?;
        if let Some(channel) = entry.channel {
            e.uint(15).ok()?;
            e.uint(u64::from(channel)).ok()?;
        }
        if let Some(bearer) = entry.bearer {
            e.uint(16).ok()?;
            e.bytes(bearer.as_bytes()).ok()?;
        }
        if let Some(rssi) = entry.rssi_dbm {
            e.uint(17).ok()?;
            e.int(i64::from(rssi)).ok()?;
        }
        if let Some(name) = entry.name {
            e.uint(18).ok()?;
            e.bytes(name.as_bytes()).ok()?;
        }
        if let Some(vip6) = entry.vip6 {
            e.uint(19).ok()?;
            e.bytes(&vip6).ok()?;
        }
        if let Some(class) = entry.device_class {
            e.uint(20).ok()?;
            e.uint(u64::from(class)).ok()?;
        }
        if let Some(capabilities) = entry.probe_capabilities {
            e.uint(21).ok()?;
            e.uint(u64::from(capabilities)).ok()?;
        }
        if let Some(authenticated) = entry.authenticated {
            e.uint(22).ok()?;
            e.bool(authenticated).ok()?;
        }
        if let Some(uptime) = entry.uptime_secs {
            e.uint(23).ok()?;
            e.uint(u64::from(uptime)).ok()?;
        }
        if let Some(endpoint) = entry.udp_endpoint {
            e.uint(24).ok()?;
            e.bytes(endpoint.as_bytes()).ok()?;
        }
        if let Some(network) = entry.network_name {
            e.uint(25).ok()?;
            e.bytes(network.as_bytes()).ok()?;
        }
        e.end().ok()?;
    }
    e.end().ok()?;
    e.end().ok()?;
    e.end().ok()?;
    Some(e.len())
}

/// Decode the result of a correlated `discovery.nodes` stream response.
/// Unknown fields are skipped so an older host can inspect newer firmware.
pub fn decode_devices_observed_response(packet: &[u8]) -> Option<Vec<ObservedDeviceOwned>> {
    let record = decode(packet)?;
    if record.component != Some(Name::Tag(ANNOUNCE_COMPONENT))
        || record.method != Some(Name::Tag(ANNOUNCE_DEVICES_OBSERVED))
    {
        return None;
    }
    let mut result = Decoder::new(record.result?);
    result.begin_tagged_or_map().ok()?;
    if result.uint().ok()? != 1 {
        return None;
    }
    result.begin_list().ok()?;
    let mut devices = Vec::new();
    while !result.at_container_end() {
        result.begin_tagged_or_map().ok()?;
        let mut device = ObservedDeviceOwned::default();
        while !result.at_container_end() {
            match result.uint().ok()? {
                1 => device.device_id.extend_from_slice(result.bytes().ok()?),
                2 => {
                    let peer: [u8; 6] = result.bytes().ok()?.try_into().ok()?;
                    device.peer = (peer != [0; 6]).then_some(peer);
                }
                3 => device.bssid = Some(result.bytes().ok()?.try_into().ok()?),
                4 => device.available_fields = u32::try_from(result.uint().ok()?).ok()?,
                5 => device.first_seen_ms = u32::try_from(result.uint().ok()?).ok()?,
                6 => device.last_seen_ms = u32::try_from(result.uint().ok()?).ok()?,
                7 => device.packets = u32::try_from(result.uint().ok()?).ok()?,
                8 => device.active_publish_rx = u32::try_from(result.uint().ok()?).ok()?,
                9 => device.active_subscribe_rx = u32::try_from(result.uint().ok()?).ok()?,
                10 => device.followup_rx = u32::try_from(result.uint().ok()?).ok()?,
                11 => device.last_kind = u8::try_from(result.uint().ok()?).ok()?,
                12 => device.last_payload_len = u16::try_from(result.uint().ok()?).ok()?,
                13 => device.last_payload_hash = u32::try_from(result.uint().ok()?).ok()?,
                14 => device.unavailable_fields = u32::try_from(result.uint().ok()?).ok()?,
                15 => device.channel = Some(u8::try_from(result.uint().ok()?).ok()?),
                16 => device.bearer = Some(String::from_utf8(result.bytes().ok()?.to_vec()).ok()?),
                17 => device.rssi_dbm = Some(i16::try_from(result.int().ok()?).ok()?),
                18 => device.name = Some(String::from_utf8(result.bytes().ok()?.to_vec()).ok()?),
                19 => device.vip6 = Some(result.bytes().ok()?.try_into().ok()?),
                20 => device.device_class = Some(u8::try_from(result.uint().ok()?).ok()?),
                21 => device.probe_capabilities = Some(u16::try_from(result.uint().ok()?).ok()?),
                22 => device.authenticated = Some(result.bool().ok()?),
                23 => device.uptime_secs = Some(u32::try_from(result.uint().ok()?).ok()?),
                24 => device.udp_endpoint = Some(String::from_utf8(result.bytes().ok()?.to_vec()).ok()?),
                25 => device.network_name = Some(String::from_utf8(result.bytes().ok()?.to_vec()).ok()?),
                _ => result.skip().ok()?,
            }
        }
        devices.push(device);
    }
    (result.at_container_end() && result.is_finished()).then_some(devices)
}

pub fn decode_record(record: Record<'_>) -> Option<Announce> {
    if record.component != Some(Name::Tag(ANNOUNCE_COMPONENT)) {
        return None;
    }
    let kind = match record.method? {
        Name::Tag(
            value @ (ANNOUNCE_DISCOVERY
            | ANNOUNCE_TRANSITION_BEGIN
            | ANNOUNCE_SLEEP_PENDING
            | ANNOUNCE_TRANSITION_COMPLETE
            | ANNOUNCE_WAKE),
        ) => value,
        _ => return None,
    };
    let mut d = Decoder::new(record.fields?);
    d.begin_tagged_or_map().ok()?;
    let mut announce = Announce {
        kind,
        device_id: [0; MAX_DEVICE_ID],
        device_id_len: 0,
        uptime_secs: 0,
        device_class: DEVICE_CLASS_UNKNOWN,
        probe_capabilities: 0,
        public_key: [0; MAX_PUBLIC_KEY],
        public_key_len: 0,
        signature: [0; SIGNATURE_LEN],
        signature_len: 0,
        device_name: [0; MAX_DEVICE_NAME],
        device_name_len: 0,
        device_domain: [0; MAX_DEVICE_DOMAIN],
        device_domain_len: 0,
        network_name: [0; MAX_NETWORK_NAME],
        network_name_len: 0,
        wifi_channel: 0,
        sta_link_local_v6: [0; 16],
        sta_link_local_v6_present: false,
        udp_port: 0,
        udp_link_local_v6: [0; 16],
        udp_link_local_v6_present: false,
        recovery: false,
    };
    let mut prev_tag: Option<u64> = None;
    while !d.consume_break() {
        let tag = d.uint().ok()?;
        if tag == 0 || prev_tag.is_some_and(|p| tag <= p) {
            return None;
        }
        prev_tag = Some(tag);
        match tag {
            FIELD_DEVICE_ID => {
                let id = d.bytes().ok()?;
                if id.is_empty() || id.len() > MAX_DEVICE_ID {
                    return None;
                }
                announce.device_id[..id.len()].copy_from_slice(id);
                announce.device_id_len = id.len() as u8;
            }
            FIELD_UPTIME_SECS => announce.uptime_secs = u32::try_from(d.uint().ok()?).ok()?,
            FIELD_DEVICE_CLASS => announce.device_class = u8::try_from(d.uint().ok()?).ok()?,
            FIELD_PROBE_CAPABILITIES => {
                announce.probe_capabilities = u16::try_from(d.uint().ok()?).ok()?
            }
            FIELD_PUBLIC_KEY => {
                let key = d.bytes().ok()?;
                if key.is_empty() || key.len() > MAX_PUBLIC_KEY || !announce.public_key().is_empty()
                {
                    return None;
                }
                announce.public_key[..key.len()].copy_from_slice(key);
                announce.public_key_len = key.len() as u8;
            }
            FIELD_SIGNATURE => {
                let signature = d.bytes().ok()?;
                if signature.len() != SIGNATURE_LEN || !announce.signature().is_empty() {
                    return None;
                }
                announce.signature.copy_from_slice(signature);
                announce.signature_len = SIGNATURE_LEN as u8;
            }
            FIELD_DEVICE_NAME => {
                let name = d.bytes().ok()?;
                if name.is_empty()
                    || name.len() > MAX_DEVICE_NAME
                    || core::str::from_utf8(name).is_err()
                    || announce.device_name().is_some()
                {
                    return None;
                }
                announce.device_name[..name.len()].copy_from_slice(name);
                announce.device_name_len = name.len() as u8;
            }
            FIELD_DEVICE_DOMAIN => {
                let domain = d.bytes().ok()?;
                if domain.is_empty()
                    || domain.len() > MAX_DEVICE_DOMAIN
                    || core::str::from_utf8(domain).is_err()
                    || announce.device_domain().is_some()
                {
                    return None;
                }
                announce.device_domain[..domain.len()].copy_from_slice(domain);
                announce.device_domain_len = domain.len() as u8;
            }
            FIELD_NETWORK_NAME => {
                let name = d.bytes().ok()?;
                if name.is_empty()
                    || name.len() > MAX_NETWORK_NAME
                    || core::str::from_utf8(name).is_err()
                    || announce.network_name().is_some()
                {
                    return None;
                }
                announce.network_name[..name.len()].copy_from_slice(name);
                announce.network_name_len = name.len() as u8;
            }
            FIELD_WIFI_CHANNEL => {
                if announce.wifi_channel != 0 {
                    return None;
                }
                let channel = u8::try_from(d.uint().ok()?).ok()?;
                if !(1..=13).contains(&channel) {
                    return None;
                }
                announce.wifi_channel = channel;
            }
            FIELD_STA_LINK_LOCAL_V6 => {
                let address: [u8; 16] = d.bytes().ok()?.try_into().ok()?;
                if announce.sta_link_local_v6_present {
                    return None;
                }
                announce.set_sta_link_local_v6(address);
            }
            FIELD_UDP_PORT => {
                if announce.udp_port != 0 {
                    return None;
                }
                let port = u16::try_from(d.uint().ok()?).ok()?;
                if port == 0 {
                    return None;
                }
                announce.set_udp_port(port);
            }
            FIELD_UDP_LINK_LOCAL_V6 => {
                if announce.udp_link_local_v6_present {
                    return None;
                }
                let address: [u8; 16] = d.bytes().ok()?.try_into().ok()?;
                announce.set_udp_link_local_v6(address);
            }
            FIELD_RECOVERY => {
                if announce.recovery || !d.bool().ok()? {
                    return None;
                }
                announce.recovery = true;
            }
            _ => d.validate_value().ok()?,
        }
    }
    (announce.device_id_len != 0
        && (announce.public_key_len == 0) == (announce.signature_len == 0)
        && (announce.udp_port == 0 || announce.udp_link_local_v6_present)
        && d.is_finished())
    .then_some(announce)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn service_info_handoff_copies_one_record_and_preserves_it_for_small_output() {
        let handoff = ServiceInfoHandoff::<4>::new();
        let peer = [1, 2, 3, 4, 5, 6];
        assert!(handoff.try_store(peer, b"data"));
        assert!(!handoff.try_store([6, 5, 4, 3, 2, 1], b"busy"));

        let mut taken_peer = [0; 6];
        let mut short = [0; 3];
        assert_eq!(handoff.take(&mut taken_peer, &mut short), None);

        let mut output = [0; 4];
        let len = handoff.take(&mut taken_peer, &mut output).unwrap();
        assert_eq!(len, 4);
        assert_eq!(taken_peer, peer);
        assert_eq!(&output[..len], b"data");
        assert!(handoff.try_store(peer, b"next"));
        assert!(!handoff.try_store(peer, b"oversize"));
    }

    #[test]
    fn service_info_handoff_admits_only_one_concurrent_callback_record() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let handoff = Arc::new(ServiceInfoHandoff::<8>::new());
        let start = Arc::new(Barrier::new(3));
        let producers = [
            ([1, 2, 3, 4, 5, 6], *b"first!!!"),
            ([6, 5, 4, 3, 2, 1], *b"second!!"),
        ];
        let results = producers.map(|(peer, record)| {
            let handoff = Arc::clone(&handoff);
            let start = Arc::clone(&start);
            thread::spawn(move || {
                start.wait();
                (peer, record, handoff.try_store(peer, &record))
            })
        });

        start.wait();
        let outcomes = results.map(|producer| producer.join().unwrap());
        assert_eq!(
            outcomes.iter().filter(|(_, _, accepted)| *accepted).count(),
            1
        );

        let (expected_peer, expected_record, _) = outcomes
            .into_iter()
            .find(|(_, _, accepted)| *accepted)
            .unwrap();
        let mut peer = [0; 6];
        let mut record = [0; 8];
        assert_eq!(handoff.take(&mut peer, &mut record), Some(record.len()));
        assert_eq!(peer, expected_peer);
        assert_eq!(record, expected_record);
    }

    #[test]
    fn concrete_esp_classes_select_the_matching_flash_cpu() {
        assert!(is_esp_device_class(DEVICE_CLASS_ESP));
        assert!(is_esp_device_class(DEVICE_CLASS_ESP32));
        assert!(is_esp_device_class(DEVICE_CLASS_ESP32C6));
        assert!(is_esp_device_class(DEVICE_CLASS_ESP32S3));
        assert_eq!(flash_cpu_for_device_class(DEVICE_CLASS_ESP), None);
        assert_eq!(flash_cpu_for_device_class(DEVICE_CLASS_ESP32), Some(0));
        assert_eq!(flash_cpu_for_device_class(DEVICE_CLASS_ESP32C6), Some(13));
        assert_eq!(flash_cpu_for_device_class(DEVICE_CLASS_ESP32S3), Some(9));
        assert_eq!(device_class_name(DEVICE_CLASS_ESP), "esp-legacy");
    }

    #[test]
    fn announce_round_trips_as_one_direct_record() {
        let mut id = [0; MAX_DEVICE_ID];
        id[..6].copy_from_slice(b"e6-c6!");
        let mut announce = Announce::discovery(id, 6, 900);
        announce.set_probe_descriptor(DEVICE_CLASS_ESP, 0x1f);
        assert!(announce.set_device_name("lora-3"));
        assert!(announce.set_device_domain("test.webinf.info"));
        assert!(announce.set_network_name("mesh-test"));
        assert!(announce.set_wifi_channel(6));
        announce.set_udp_port(3336);
        announce.set_udp_link_local_v6("fe80::1234".parse::<Ipv6Addr>().unwrap().octets());
        let mut wire = [0; 128];
        let used = encode(announce, &mut wire).unwrap();
        assert_eq!(decode_announce(&wire[..used]), Some(announce));
    }

    #[test]
    fn recovery_marker_is_optional_and_does_not_grow_main_announce() {
        let mut id = [0; MAX_DEVICE_ID];
        id[..6].copy_from_slice(b"e6-c6!");
        let main = Announce::discovery(id, 6, 900);
        let mut main_wire = [0; 64];
        let main_used = encode(main, &mut main_wire).unwrap();

        let mut recovery = main;
        recovery.recovery = true;
        let mut recovery_wire = [0; 64];
        let recovery_used = encode(recovery, &mut recovery_wire).unwrap();

        assert_eq!(decode_announce(&main_wire[..main_used]), Some(main));
        assert!(!decode_announce(&main_wire[..main_used]).unwrap().recovery);
        assert_eq!(
            decode_announce(&recovery_wire[..recovery_used]),
            Some(recovery)
        );
        assert_eq!(recovery_used, main_used + 2);
    }

    #[test]
    fn directed_discovery_reuses_the_signed_announce_record() {
        let mut request = [0u8; 32];
        let request_len = encode_discovery_request(71, &mut request).unwrap();
        assert_eq!(discovery_request_id(&request[..request_len]), Some(71));
        assert!(decode_announce(&request[..request_len]).is_none());

        let mut id = [0; MAX_DEVICE_ID];
        id[..6].copy_from_slice(b"e6-c6!");
        let mut announce = Announce::discovery(id, 6, 900);
        assert!(announce.set_public_key(&[0x02; 33]));
        assert!(announce.set_signature(&[0xa5; SIGNATURE_LEN]));
        let mut response = [0u8; 256];
        let response_len = encode_discovery_response(announce, 71, &mut response).unwrap();
        let record = decode(&response[..response_len]).unwrap();
        assert_eq!(record.id, Some(71));
        assert_eq!(decode_announce(&response[..response_len]), Some(announce));
    }

    #[test]
    fn volatile_discovery_facts_preserve_the_signed_announce() {
        let mut id = [0; MAX_DEVICE_ID];
        id[..6].copy_from_slice(b"e6-c6!");
        let mut announce = Announce::discovery(id, 6, 900);
        assert!(announce.set_public_key(&[0x02; 33]));
        assert!(announce.set_signature(&[0xa5; SIGNATURE_LEN]));
        let mut signed = [0u8; 256];
        let signed_len = encode(announce, &mut signed).unwrap();
        let facts = DiscoveryFacts {
            nan_cluster_suffix: Some([4, 5, 6]),
            nan_service_observations: 7,
            nan_visible_nodes: 2,
        };
        let mut wrapped = [0u8; 320];
        let wrapped_len =
            encode_with_discovery_facts(&signed[..signed_len], facts, &mut wrapped).unwrap();
        let record = decode(&wrapped[..wrapped_len]).unwrap();
        assert_eq!(decode_record(record), Some(announce));
        assert_eq!(discovery_facts(record), Some(facts));
        let mut original_signing = [0u8; 256];
        let mut wrapped_signing = [0u8; 256];
        let original_signing_len = signing_bytes(announce, &mut original_signing).unwrap();
        let wrapped_signing_len =
            signing_bytes(decode_record(record).unwrap(), &mut wrapped_signing).unwrap();
        assert_eq!(
            &original_signing[..original_signing_len],
            &wrapped_signing[..wrapped_signing_len]
        );
    }

    #[test]
    fn observed_request_is_separate_from_broadcast_presence() {
        let mut request = [0; 32];
        let used = encode_observed_request(&mut request).unwrap();
        assert!(is_observed_request(&request[..used]));
        assert!(decode_announce(&request[..used]).is_none());

        let entries = [ObservedAnnounce {
            device_id: b"e6-c6!",
            source_mac: [1, 2, 3, 4, 5, 6],
            source_ip: &[0; 16],
            uptime_secs: 20,
            kind: ANNOUNCE_DISCOVERY as u8,
            last_seen_ms: 500,
        }];
        let mut response = [0; 192];
        assert!(encode_observed_response(&entries, &mut response).is_some());
    }

    #[test]
    fn followup_observation_request_and_ten_entries_fit_control_mtu() {
        let mut request = [0; 32];
        let used = encode_followups_observed_request(&mut request).unwrap();
        assert!(is_followups_observed_request(&request[..used]));
        assert!(decode_announce(&request[..used]).is_none());

        let entry = ObservedFollowup {
            source: [1, 2, 3, 4, 5, 6],
            target: [6, 5, 4, 3, 2, 1],
            msg_type: 7,
            seq: 21,
            payload_len: 231,
            payload_hash: 0x1234_5678,
            last_seen_ms: 1_000,
        };
        let entries = [entry; 10];
        let mut response = [0; 1_100];
        assert!(encode_followups_observed_response(&entries, &mut response).is_some());
    }

    #[test]
    fn device_observation_request_and_ten_entries_fit_control_mtu() {
        let mut request = [0; 32];
        let used = encode_devices_observed_request(&mut request).unwrap();
        assert!(is_devices_observed_request(&request[..used]));
        let entry = ObservedDevice {
            device_id: &[],
            peer: [1, 2, 3, 4, 5, 6],
            bssid: Some([0x50, 0x6f, 0x9a, 1, 2, 3]),
            channel: Some(6),
            available_fields: crate::discovery::OBSERVATION_PEER
                | crate::discovery::OBSERVATION_BSSID
                | crate::discovery::OBSERVATION_CHANNEL
                | crate::discovery::OBSERVATION_PAYLOAD_FINGERPRINT,
            first_seen_ms: 1,
            last_seen_ms: 2,
            packets: 3,
            active_publish_rx: 4,
            active_subscribe_rx: 5,
            followup_rx: 6,
            last_kind: 2,
            last_payload_len: 231,
            last_payload_hash: 0x1234_5678,
            ..Default::default()
        };
        let entries = [entry; 10];
        let mut direct = [0; 1_100];
        let direct_len = encode_devices_observed_response(&entries, &mut direct).unwrap();
        let fields = frpc::envelope::decode(&direct[..direct_len])
            .unwrap()
            .fields
            .unwrap();
        let mut response = [0; 1_100];
        let response_len = frpc::envelope::encode_numeric_response(
            ANNOUNCE_COMPONENT,
            ANNOUNCE_DEVICES_OBSERVED,
            7,
            fields,
            &mut response,
        )
        .unwrap();
        let decoded = decode_devices_observed_response(&response[..response_len]).unwrap();
        assert_eq!(decoded.len(), 10);
        assert_eq!(decoded[0].peer, Some(entry.peer));
        assert_eq!(decoded[0].channel, entry.channel);
        assert_eq!(decoded[0].last_payload_hash, entry.last_payload_hash);
    }

    #[test]
    fn device_rows_carry_optional_announce_attributes_per_bearer() {
        let row = ObservedDevice {
            device_id: &[0xab; 8],
            available_fields: crate::discovery::OBSERVATION_PEER | crate::discovery::OBSERVATION_RSSI,
            last_seen_ms: 9,
            bearer: Some("udp_multicast"),
            rssi_dbm: Some(-61),
            name: Some("kitchen"),
            vip6: Some([0xfd; 16]),
            device_class: Some(DEVICE_CLASS_HOST),
            probe_capabilities: Some(0x0f),
            authenticated: Some(true),
            uptime_secs: Some(1234),
            udp_endpoint: Some("[fe80::1%7]:3336"),
            network_name: Some("costin"),
            ..Default::default()
        };
        let plain = ObservedDevice {
            device_id: &[0xcd; 8],
            ..Default::default()
        };
        let mut direct = [0; 600];
        let used = encode_devices_observed_response(&[row, plain], &mut direct).unwrap();
        let fields = frpc::envelope::decode(&direct[..used]).unwrap().fields.unwrap();
        let mut response = [0; 700];
        let len = frpc::envelope::encode_numeric_response(
            ANNOUNCE_COMPONENT,
            ANNOUNCE_DEVICES_OBSERVED,
            3,
            fields,
            &mut response,
        )
        .unwrap();
        let decoded = decode_devices_observed_response(&response[..len]).unwrap();
        assert_eq!(decoded.len(), 2);
        let first = &decoded[0];
        assert_eq!(first.bearer.as_deref(), Some("udp_multicast"));
        assert_eq!(first.rssi_dbm, Some(-61));
        assert_eq!(first.name.as_deref(), Some("kitchen"));
        assert_eq!(first.vip6, Some([0xfd; 16]));
        assert_eq!(first.device_class, Some(DEVICE_CLASS_HOST));
        assert_eq!(first.probe_capabilities, Some(0x0f));
        assert_eq!(first.authenticated, Some(true));
        assert_eq!(first.uptime_secs, Some(1234));
        assert_eq!(first.udp_endpoint.as_deref(), Some("[fe80::1%7]:3336"));
        assert_eq!(first.network_name.as_deref(), Some("costin"));
        // A row without them (a firmware row) has none of them.
        assert_eq!(decoded[1].bearer, None);
        assert_eq!(decoded[1].authenticated, None);
    }

    #[test]
    fn nan_wakeup_is_a_bounded_targeted_controller_action() {
        let target = [0xd8, 0xa0, 0x1d, 0x4c, 0x5e, 0x1c];
        let mut wire = [0; 48];
        let used = encode_nan_wakeup_request(target, 7, &mut wire).unwrap();
        let record = frpc::envelope::decode(&wire[..used]).unwrap();
        assert_eq!(record.id, Some(7));
        assert_eq!(decode_nan_wakeup_request(record), Some(target));
    }

    #[test]
    fn maximum_signed_host_announce_fits_host_scratch() {
        let mut id = [0; MAX_DEVICE_ID];
        id[..6].copy_from_slice(b"host01");
        let mut announce = Announce::discovery(id, 6, 1);
        assert!(announce.set_public_key(&[0x5a; MAX_PUBLIC_KEY]));
        assert!(announce.set_signature(&[0xa5; SIGNATURE_LEN]));
        let mut signing = [0; 384];
        assert!(signing_bytes(announce, &mut signing).is_some());
        let mut encoded = [0; 384];
        assert!(encode(announce, &mut encoded).is_some());
    }

    #[test]
    fn signed_compressed_p256_announce_fits_nan_service_info() {
        let mut id = [0; MAX_DEVICE_ID];
        id[..IDENTITY_HINT_LEN].copy_from_slice(&[1; IDENTITY_HINT_LEN]);
        let mut announce = Announce::discovery(id, IDENTITY_HINT_LEN as u8, 1);
        assert!(announce.set_public_key(&[0x02; 33]));
        assert!(announce.set_signature(&[0xa5; SIGNATURE_LEN]));
        assert!(announce.set_device_name("esp-main"));
        announce.set_wifi_channel(6);
        announce
            .set_udp_link_local_v6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0xff, 0xfe, 0, 0, 1]);
        announce.set_udp_port(3336);
        let mut encoded = [0; 255];
        let used = encode(announce, &mut encoded).expect("signed ESP announce encodes");
        assert!(used <= encoded.len());
        let decoded = decode_announce(&encoded[..used]).expect("same common record decodes");
        assert_eq!(decoded.public_key(), announce.public_key());
        assert_eq!(decoded.signature(), announce.signature());
    }

    #[test]
    fn public_key_virtual_ip6_is_stable_and_in_fc00_prefix() {
        let key = b"a public key is the virtual identity input";
        let address = virtual_ip6(key).unwrap();
        assert_eq!(address[0], 0xfc);
        assert_eq!(&address[8..], &identity_hint(key).unwrap());
        assert_eq!(Some(address), virtual_ip6_from_identity_hint(&address[8..]));
        assert_eq!(Some(address), virtual_ip6(key));
        assert_eq!(virtual_ip6(&[]), None);
        assert_eq!(identity_hint(&[]), None);
    }

    #[test]
    fn signature_verification_covers_raw_fields_with_unknown_fields_and_ascending_tags() {
        use p256::ecdsa::{Signature, SigningKey, signature::Signer};
        let key = SigningKey::from(p256::SecretKey::from_slice(&[9; 32]).unwrap());
        let pub_bytes = key.verifying_key().to_sec1_point(true);
        let pub_slice = pub_bytes.as_bytes();
        let digest = Sha256::digest(pub_slice);
        let dev_id = &digest[..16];

        let mut unsigned_buf = [0u8; 256];
        let mut e = Encoder::from_slice(&mut unsigned_buf);
        e.begin_tagged().unwrap();
        e.uint(1).unwrap();
        e.uint(ANNOUNCE_COMPONENT).unwrap();
        e.uint(2).unwrap();
        e.uint(ANNOUNCE_DISCOVERY).unwrap();
        e.uint(5).unwrap();
        e.begin_tagged().unwrap();
        e.uint(FIELD_DEVICE_ID).unwrap();
        e.bytes(dev_id).unwrap();
        e.uint(FIELD_UPTIME_SECS).unwrap();
        e.uint(7).unwrap();
        e.uint(FIELD_PUBLIC_KEY).unwrap();
        e.bytes(pub_slice).unwrap();
        e.uint(99).unwrap();
        e.bytes(b"extra").unwrap();
        e.end().unwrap();
        e.end().unwrap();
        let ulen = e.len();
        let sig: Signature = key.sign(&unsigned_buf[..ulen]);

        let mut signed_buf = [0u8; 320];
        let mut e = Encoder::from_slice(&mut signed_buf);
        e.begin_tagged().unwrap();
        e.uint(1).unwrap();
        e.uint(ANNOUNCE_COMPONENT).unwrap();
        e.uint(2).unwrap();
        e.uint(ANNOUNCE_DISCOVERY).unwrap();
        e.uint(5).unwrap();
        e.begin_tagged().unwrap();
        e.uint(FIELD_DEVICE_ID).unwrap();
        e.bytes(dev_id).unwrap();
        e.uint(FIELD_UPTIME_SECS).unwrap();
        e.uint(7).unwrap();
        e.uint(FIELD_PUBLIC_KEY).unwrap();
        e.bytes(pub_slice).unwrap();
        e.uint(FIELD_SIGNATURE).unwrap();
        e.bytes(&sig.to_bytes()).unwrap();
        e.uint(99).unwrap();
        e.bytes(b"extra").unwrap();
        e.end().unwrap();
        e.end().unwrap();
        let slen = e.len();
        assert!(verify_identity(&signed_buf[..slen]));

        // MAP (0xF3) inner container must fail signed verification even if signature matches.
        let mut map_buf = [0u8; 320];
        let mut e = Encoder::from_slice(&mut map_buf);
        e.begin_tagged().unwrap();
        e.uint(1).unwrap();
        e.uint(ANNOUNCE_COMPONENT).unwrap();
        e.uint(2).unwrap();
        e.uint(ANNOUNCE_DISCOVERY).unwrap();
        e.uint(5).unwrap();
        e.begin_map().unwrap();
        e.uint(FIELD_DEVICE_ID).unwrap();
        e.bytes(dev_id).unwrap();
        e.uint(FIELD_UPTIME_SECS).unwrap();
        e.uint(7).unwrap();
        e.uint(FIELD_PUBLIC_KEY).unwrap();
        e.bytes(pub_slice).unwrap();
        e.uint(FIELD_SIGNATURE).unwrap();
        e.bytes(&sig.to_bytes()).unwrap();
        e.uint(99).unwrap();
        e.bytes(b"extra").unwrap();
        e.end().unwrap();
        e.end().unwrap();
        let mlen = e.len();
        assert!(!verify_identity(&map_buf[..mlen]));

        // Out-of-order tags fail decode_announce and verify_identity.
        let mut ooo = [0u8; 128];
        let mut e = Encoder::from_slice(&mut ooo);
        e.begin_tagged().unwrap();
        e.uint(1).unwrap();
        e.uint(ANNOUNCE_COMPONENT).unwrap();
        e.uint(2).unwrap();
        e.uint(ANNOUNCE_DISCOVERY).unwrap();
        e.uint(5).unwrap();
        e.begin_tagged().unwrap();
        e.uint(FIELD_UPTIME_SECS).unwrap();
        e.uint(7).unwrap();
        e.uint(FIELD_DEVICE_ID).unwrap();
        e.bytes(dev_id).unwrap();
        e.end().unwrap();
        e.end().unwrap();
        let ooo_len = e.len();
        assert!(decode_announce(&ooo[..ooo_len]).is_none());
        assert!(!verify_identity(&ooo[..ooo_len]));

        // Duplicate tags fail decode_announce and verify_identity.
        let mut dup = [0u8; 128];
        let mut e = Encoder::from_slice(&mut dup);
        e.begin_tagged().unwrap();
        e.uint(1).unwrap();
        e.uint(ANNOUNCE_COMPONENT).unwrap();
        e.uint(2).unwrap();
        e.uint(ANNOUNCE_DISCOVERY).unwrap();
        e.uint(5).unwrap();
        e.begin_tagged().unwrap();
        e.uint(FIELD_DEVICE_ID).unwrap();
        e.bytes(dev_id).unwrap();
        e.uint(FIELD_DEVICE_ID).unwrap();
        e.bytes(dev_id).unwrap();
        e.end().unwrap();
        e.end().unwrap();
        let dup_len = e.len();
        assert!(decode_announce(&dup[..dup_len]).is_none());

        // Injecting unsigned field 99 into an already-signed announce breaks verification.
        let mut announce = Announce::discovery(
            dev_id.try_into().unwrap(),
            16,
            7,
        );
        assert!(announce.set_public_key(pub_slice));
        let mut sbytes = [0u8; 256];
        let sn = signing_bytes(announce, &mut sbytes).unwrap();
        let ssig: Signature = key.sign(&sbytes[..sn]);
        assert!(announce.set_signature(&ssig.to_bytes()));
        let mut base = [0u8; 256];
        let bn = encode(announce, &mut base).unwrap();
        assert!(verify_identity(&base[..bn]));
        let brec = decode(&base[..bn]).unwrap();
        let bf = brec.fields.unwrap();
        let mut injected = [0u8; 320];
        let mut e = Encoder::from_slice(&mut injected);
        e.begin_tagged().unwrap();
        e.uint(1).unwrap();
        e.uint(ANNOUNCE_COMPONENT).unwrap();
        e.uint(2).unwrap();
        e.uint(ANNOUNCE_DISCOVERY).unwrap();
        e.uint(5).unwrap();
        e.raw(&bf[..bf.len() - 1]).unwrap();
        e.uint(99).unwrap();
        e.bytes(b"tamper").unwrap();
        e.end().unwrap();
        e.end().unwrap();
        let ilen = e.len();
        assert!(decode_announce(&injected[..ilen]).is_some());
        assert!(!verify_identity(&injected[..ilen]));
    }
}
