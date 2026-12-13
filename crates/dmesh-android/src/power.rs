//! Android platform power and memory facts.
//!
//! Adapters submit partial observations; the runtime retains the latest known
//! values for telemetry and scheduling policy.

use fval::flat::{Flat, Kind};
use serde_json::Value;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PowerObservation {
    pub battery_percent: Option<u8>,
    pub charging: Option<bool>,
    pub power_save: Option<bool>,
    pub idle: Option<bool>,
    pub idle_ms: Option<u64>,
    pub total_idle_ms: Option<u64>,
    pub charging_ms: Option<u64>,
    pub memory_available_bytes: Option<u64>,
    pub memory_low: Option<bool>,
    pub memory_threshold_bytes: Option<u64>,
    pub trim_level: Option<u32>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BatteryState {
    pub battery_percent: Option<u8>,
    pub charging: Option<bool>,
    pub power_save: Option<bool>,
    pub idle: Option<bool>,
    pub idle_ms: Option<u64>,
    pub total_idle_ms: Option<u64>,
    pub charging_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PowerState {
    pub battery: BatteryState,
    pub memory_available_bytes: Option<u64>,
    pub memory_low: Option<bool>,
    pub memory_threshold_bytes: Option<u64>,
    pub trim_level: Option<u32>,
}

impl PowerState {
    /// Merge a partial observation without inventing values for unobserved fields.
    pub fn apply(&mut self, update: PowerObservation) {
        macro_rules! apply {
            ($field:ident) => {
                if update.$field.is_some() {
                    self.$field = update.$field;
                }
            };
        }
        self.battery.apply(update);
        apply!(memory_available_bytes);
        apply!(memory_low);
        apply!(memory_threshold_bytes);
        apply!(trim_level);
    }
}

impl BatteryState {
    pub fn apply(&mut self, update: PowerObservation) {
        macro_rules! apply {
            ($field:ident) => {
                if update.$field.is_some() {
                    self.$field = update.$field;
                }
            };
        }
        apply!(battery_percent);
        apply!(charging);
        apply!(power_save);
        apply!(idle);
        apply!(idle_ms);
        apply!(total_idle_ms);
        apply!(charging_ms);
    }
}

/// Decode the private Android Part 2 (`fval::flat`) IPC update into the battery fields.
pub fn decode_battery_cbor_observation(input: &[u8]) -> Result<PowerObservation, &'static str> {
    if input.len() > 512 {
        return Err("battery observation exceeds 512-byte limit");
    }
    let flat = Flat::from_bytes(input).map_err(|_| "invalid battery flat buffer")?;
    flat.validate_all()
        .map_err(|_| "invalid battery flat buffer")?;
    let root = flat.root();
    if root.kind().ok() != Some(Kind::Map) {
        return Err("invalid battery flat buffer");
    }
    let count = root.len().map_err(|_| "invalid battery flat buffer")?;
    if count == 0 || count > 7 {
        return Err("battery observation must be a 1..=7 entry map");
    }
    let mut observation = PowerObservation::default();
    let mut seen = 0u8;
    for i in 0..count {
        let (key_val, value) = root
            .pair_at(i)
            .map_err(|_| "invalid battery flat buffer")?;
        let key = key_val
            .as_bytes()
            .map_err(|_| "battery field must be text")?;
        let bit: u8 = match key {
            b"battery_percent" => {
                let raw = value.as_u64().map_err(|_| "invalid battery percentage")?;
                observation.battery_percent = Some(
                    u8::try_from(raw)
                        .ok()
                        .filter(|v| *v <= 100)
                        .ok_or("battery percentage must be 0..100")?,
                );
                1
            }
            b"charging" => {
                observation.charging = Some(value.as_bool().map_err(|_| "invalid charging flag")?);
                2
            }
            b"power_save" => {
                observation.power_save =
                    Some(value.as_bool().map_err(|_| "invalid power-save flag")?);
                4
            }
            b"idle" => {
                observation.idle = Some(value.as_bool().map_err(|_| "invalid idle flag")?);
                8
            }
            b"idle_ms" => {
                observation.idle_ms = Some(value.as_u64().map_err(|_| "invalid idle duration")?);
                16
            }
            b"total_idle_ms" => {
                observation.total_idle_ms =
                    Some(value.as_u64().map_err(|_| "invalid total idle duration")?);
                32
            }
            b"charging_ms" => {
                observation.charging_ms =
                    Some(value.as_u64().map_err(|_| "invalid charging duration")?);
                64
            }
            _ => return Err("unsupported battery field"),
        };
        if seen & bit != 0 {
            return Err("duplicate battery field");
        }
        seen |= bit;
    }
    Ok(observation)
}

/// Decode the size-limited (2 KiB) platform-fact JSON projection used by Android.
pub fn decode_json_observation(input: &[u8]) -> Result<PowerObservation, &'static str> {
    const MAX_BYTES: usize = 2 * 1024;
    const MAX_TEXT: usize = 256;
    if input.len() > MAX_BYTES {
        return Err("power observation exceeds 2 KiB limit");
    }
    let value: Value = serde_json::from_slice(input).map_err(|_| "invalid power observation")?;
    let values = value
        .as_object()
        .ok_or("power observation must be an object")?;
    const FIELDS: &[&str] = &[
        "source",
        "event",
        "battery_percent",
        "charging",
        "status",
        "plugged",
        "power_save",
        "idle",
        "idle_ms",
        "total_idle_ms",
        "charging_ms",
        "memory_available_bytes",
        "memory_low",
        "memory_threshold_bytes",
        "trim_level",
    ];
    if values.keys().any(|key| !FIELDS.contains(&key.as_str())) {
        return Err("power observation contains unsupported field");
    }
    for key in ["source", "event"] {
        if let Some(value) = values.get(key)
            && !value.as_str().is_some_and(|text| text.len() <= MAX_TEXT)
        {
            return Err("power observation metadata exceeds 256-byte limit");
        }
    }
    let uint = |key| uint(values, key);
    let battery_percent = match uint("battery_percent")? {
        Some(value) if value <= 100 => Some(value as u8),
        Some(_) => return Err("battery percentage must be 0..100"),
        None => None,
    };
    let _ = uint("status")?;
    let _ = uint("plugged")?;
    Ok(PowerObservation {
        battery_percent,
        charging: boolean(values, "charging")?,
        power_save: boolean(values, "power_save")?,
        idle: boolean(values, "idle")?,
        idle_ms: uint("idle_ms")?,
        total_idle_ms: uint("total_idle_ms")?,
        charging_ms: uint("charging_ms")?,
        memory_available_bytes: uint("memory_available_bytes")?,
        memory_low: boolean(values, "memory_low")?,
        memory_threshold_bytes: uint("memory_threshold_bytes")?,
        trim_level: match uint("trim_level")? {
            Some(value) => Some(u32::try_from(value).map_err(|_| "trim level exceeds u32")?),
            None => None,
        },
    })
}

fn uint(
    values: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<u64>, &'static str> {
    values.get(key).map_or(Ok(None), |value| {
        value
            .as_u64()
            .map(Some)
            .ok_or("power observation integer must be unsigned")
    })
}

fn boolean(
    values: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<bool>, &'static str> {
    values.get(key).map_or(Ok(None), |value| {
        value
            .as_bool()
            .map(Some)
            .ok_or("power observation boolean must be boolean")
    })
}

pub fn json_status(state: PowerState) -> serde_json::Value {
    serde_json::json!({
        "battery_percent": state.battery.battery_percent,
        "charging": state.battery.charging,
        "power_save": state.battery.power_save,
        "idle": state.battery.idle,
        "idle_ms": state.battery.idle_ms,
        "total_idle_ms": state.battery.total_idle_ms,
        "charging_ms": state.battery.charging_ms,
        "memory_available_bytes": state.memory_available_bytes,
        "memory_low": state.memory_low,
        "memory_threshold_bytes": state.memory_threshold_bytes,
        "trim_level": state.trim_level,
    })
}

pub fn battery_json_status(state: BatteryState) -> serde_json::Value {
    serde_json::json!({
        "battery_percent": state.battery_percent,
        "charging": state.charging,
        "power_save": state.power_save,
        "idle": state.idle,
        "idle_ms": state.idle_ms,
        "total_idle_ms": state.total_idle_ms,
        "charging_ms": state.charging_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fval::flat::Builder;

    #[test]
    fn partial_observations_preserve_other_platform_facts() {
        let mut state = PowerState::default();
        state.apply(PowerObservation {
            battery_percent: Some(54),
            power_save: Some(true),
            ..PowerObservation::default()
        });
        state.apply(PowerObservation {
            memory_available_bytes: Some(1024),
            memory_low: Some(false),
            ..PowerObservation::default()
        });
        assert_eq!(state.battery.battery_percent, Some(54));
        assert_eq!(state.battery.power_save, Some(true));
        assert_eq!(state.memory_available_bytes, Some(1024));
    }

    #[test]
    fn json_projection_is_platform_neutral_and_size_limited() {
        let observation = decode_json_observation(
            br#"{"source":"android","event":"battery","battery_percent":67,"power_save":true,"status":2}"#,
        )
        .unwrap();
        let mut state = PowerState::default();
        state.apply(observation);
        assert_eq!(json_status(state)["battery_percent"], 67);
        assert!(decode_json_observation(br#"{"unknown":true}"#).is_err());
    }

    #[test]
    fn battery_cbor_update_rejects_duplicate_fields() {
        let mut b = Builder::new_vec().with_sorted(true);
        b.begin_map().unwrap();
        b.bytes(b"battery_percent").unwrap();
        b.u64(67).unwrap();
        b.bytes(b"charging").unwrap();
        b.bool(true).unwrap();
        b.bytes(b"idle_ms").unwrap();
        b.u64(1200).unwrap();
        b.end().unwrap();
        let flat = b.finish_vec().unwrap();
        let expected_words: &[u32] = &[
            0x7474_6162, // 0: "batt"
            0x5f79_7265, // 1: "ery_"
            0x6372_6570, // 2: "perc"
            0x0074_6e65, // 3: "ent\0"
            0x7261_6863, // 4: "char"
            0x676e_6967, // 5: "ging" (8B-aligned at word 4)
            0x656c_6469, // 6: "idle"
            0x0073_6d5f, // 7: "_ms\0"
            0x8008_000F, // 8: SLICE(rel=8 -> word 0, len=15) -> "battery_percent"
            0x0000_0043, // 9: 67
            0x8004_0008, // 10: SLICE(rel=4 -> word 4, len=8) -> "charging"
            0xDD00_0000, // 11: TRUE
            0x8002_0007, // 12: SLICE(rel=2 -> word 6, len=7) -> "idle_ms"
            0x0000_04B0, // 13: 1200
            0xC880_0003, // 14: MAP root footer (SORTED, cnt=3)
        ];
        let mut expected = Vec::with_capacity(expected_words.len() * 4);
        for w in expected_words {
            expected.extend_from_slice(&w.to_le_bytes());
        }
        assert_eq!(flat, expected);
        let observation = decode_battery_cbor_observation(&flat).unwrap();
        let mut state = BatteryState::default();
        state.apply(observation);
        assert_eq!(state.battery_percent, Some(67));
        assert_eq!(state.charging, Some(true));
        assert_eq!(state.idle_ms, Some(1200));

        // Hand-crafted Part 2 MAP with duplicate "idle" keys must be rejected.
        let mut duplicate = Vec::new();
        for w in [
            u32::from_le_bytes(*b"idle"), // word 0: "idle"
            0x8001_0004u32,               // word 1: key 0 -> "idle" (dir_word=1, rel=1, len=4)
            0xDD00_0000u32,               // word 2: val 0 -> true
            0x8001_0004u32,               // word 3: key 1 -> "idle" (dir_word=1, rel=1, len=4)
            0xDC00_0000u32,               // word 4: val 1 -> false
            0xC880_0002u32,               // word 5: MAP root footer (SORTED, count=2)
        ] {
            duplicate.extend_from_slice(&w.to_le_bytes());
        }
        assert!(decode_battery_cbor_observation(&duplicate).is_err());
    }
}
