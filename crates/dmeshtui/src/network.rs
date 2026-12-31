use super::{
    Client,
    shell::wrap_line,
    wifi::{address, field, signal},
};
use dmesh_discovery::announce::{
    PROBE_CAP_AP, PROBE_CAP_NAN, PROBE_CAP_NOW, PROBE_CAP_STA, PROBE_CAP_UDP6, device_class_name,
    is_esp_device_class,
};
use ratatui::{
    Frame,
    layout::Rect,
    style::Stylize,
    text::Line,
    widgets::{Block, Paragraph},
};
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Default)]
pub struct View {
    pub lines: Vec<String>,
    pub offset: usize,
}

fn age(ms: Option<u64>) -> String {
    match ms {
        None => "age unknown".into(),
        Some(n) if n < 60_000 => format!("{}s ago", n / 1000),
        Some(n) if n < 3_600_000 => format!("{}m ago", n / 60_000),
        Some(n) => format!("{}h ago", n / 3_600_000),
    }
}

impl View {
    pub fn load(client: &Client) -> Self {
        let mut view = Self::default();
        for (method, args) in [
            ("radio_telemetry.nan_status", json!({})),
            ("radio_telemetry.now", json!({})),
            ("net.wifi_scan", json!({"fresh":false,"last_results":true})),
            ("discovery.nodes", json!({"active":false,"duration_ms":0})),
        ] {
            match client.wifi_call(method, args) {
                Ok(v) => view.append(method, &v),
                Err(e) => view.lines.push(format!("{method} unavailable: {e}")),
            }
        }
        view
    }

    fn append(&mut self, method: &str, v: &Value) {
        match method {
            "radio_telemetry.nan_status" => {
                let id = |key: &str| address(&v[key]).unwrap_or_else(|| field(v, key));
                self.lines.push(if v["active"] == false {
                    "NAN off".into()
                } else {
                    format!(
                        "NAN {} · cluster {} · sync {} · publishing {}",
                        field(v, "active"),
                        id("cluster_id"),
                        id("sync_id"),
                        field(v, "publishing")
                    )
                });
            }
            "radio_telemetry.now" => self.lines.push(format!(
                "ESP-NOW · RX {} · TX {} · failed {} · self echoes {}",
                field(v, "rx_accepted"),
                field(v, "tx_accepted"),
                field(v, "tx_failed"),
                field(v, "rx_self_echo")
            )),
            "net.wifi_scan" => {
                let aps: Vec<_> = v["entries"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|a| {
                        a["ssid"]
                            .as_str()
                            .is_some_and(|s| s.eq_ignore_ascii_case("DIRECT-dmesh"))
                    })
                    .collect();
                let count = v["direct_dmesh_aps"].as_u64().unwrap_or(aps.len() as u64);
                self.lines.push(format!(
                    "DIRECT-dmesh · {count} APs · cached {}",
                    age(v["age_ms"].as_u64())
                ));
                for ap in aps {
                    self.lines.push(format!(
                        "  {}   ch {}   {} dBm",
                        address(&ap["bssid"]).unwrap_or_else(|| "—".into()),
                        field(ap, "channel"),
                        signal(ap)
                    ));
                }
            }
            "discovery.nodes" => self.nodes(v),
            _ => unreachable!(),
        }
    }

    fn nodes(&mut self, v: &Value) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let mut devices: Vec<_> = v["devices"].as_array().into_iter().flatten().collect();
        devices.sort_by_key(|d| std::cmp::Reverse(d["last_seen_ms"].as_u64()));
        let class = |d: &Value| {
            d["announce"]["device_class"]
                .as_u64()
                .and_then(|n| u8::try_from(n).ok())
                .unwrap_or_default()
        };
        let (esp, others): (Vec<_>, Vec<_>) = devices
            .into_iter()
            .partition(|d| is_esp_device_class(class(d)));
        for (heading, rows) in [
            ("ESP devices · relay unverified", esp),
            ("Other discovered peers", others),
        ] {
            self.lines.push(format!("{heading} · {}", rows.len()));
            for d in rows {
                let a = &d["announce"];
                let name = if a["device_name"].as_str().is_some_and(|s| !s.is_empty()) {
                    field(a, "device_name")
                } else {
                    field(a, "device_id").chars().take(12).collect()
                };
                let seen =
                    |v: &Value| age(v["last_seen_ms"].as_u64().and_then(|t| now.checked_sub(t)));
                let kind = class(d);
                let mut line = format!("  {name} · {} · {}", device_class_name(kind), seen(d));
                if is_esp_device_class(kind) {
                    let bits = a["probe_capabilities"].as_u64().unwrap_or_default();
                    let caps: Vec<_> = [
                        (PROBE_CAP_NOW, "NOW"),
                        (PROBE_CAP_NAN, "NAN"),
                        (PROBE_CAP_STA, "STA"),
                        (PROBE_CAP_AP, "AP"),
                        (PROBE_CAP_UDP6, "UDP6"),
                    ]
                    .into_iter()
                    .filter_map(|(bit, label)| (bits & u64::from(bit) != 0).then_some(label))
                    .collect();
                    if !caps.is_empty() {
                        line.push_str(&format!(" · probes {}", caps.join("/")));
                    }
                }
                self.lines.push(line);
                for (link, o) in d["observations"].as_object().into_iter().flatten() {
                    let mut line =
                        format!("    {} · {}", link.replace(char::is_control, " "), seen(o));
                    if let Some(ch) = o["last_channel"].as_u64() {
                        line.push_str(&format!(" · ch {ch}"));
                    }
                    if let Some(dbm) = o["last_rssi_dbm"].as_i64() {
                        line.push_str(&format!(" · {dbm} dBm"));
                    }
                    self.lines.push(line);
                }
            }
        }
    }

    pub fn draw(&mut self, frame: &mut Frame, area: Rect) {
        let rows: Vec<_> = self
            .lines
            .iter()
            .flat_map(|s| {
                wrap_line(s, area.width.saturating_sub(2) as usize)
                    .into_iter()
                    .map(|text| {
                        if s.starts_with(' ') {
                            Line::from(text)
                        } else {
                            Line::from(text).cyan()
                        }
                    })
            })
            .collect();
        let height = area.height.saturating_sub(2) as usize;
        self.offset = self.offset.min(rows.len().saturating_sub(height));
        let title = format!(
            " Mesh status · {}–{} of {} ",
            self.offset + 1,
            (self.offset + height).min(rows.len()),
            rows.len()
        );
        let visible: Vec<_> = rows.into_iter().skip(self.offset).take(height).collect();
        frame.render_widget(
            Paragraph::new(visible).block(Block::bordered().title(title)),
            area,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cached_links_and_esp_probe_support_are_distinct() {
        let mut view = View::default();
        view.append("net.wifi_scan",&json!({"age_ms":4500,"entries":[{"ssid":"other"},{"ssid":"DIRECT-dmesh","bssid":"base64:UISSFR6V","channel":6,"signal_dbm":-46}]}));
        view.append("discovery.nodes",&json!({"devices":[{"announce":{"device_class":5,"device_name":"node\n1","probe_capabilities":18},"observations":{"udp_multicast":{},"espnow":{"last_rssi_dbm":-68}}}]}));
        let s = view.lines.join("\n");
        for text in [
            "cached 4s",
            "50:84:92:15:1e:95",
            "node 1",
            "esp32c6",
            "relay unverified",
            "NOW/UDP6",
            "udp_multicast",
            "espnow",
            "-68 dBm",
        ] {
            assert!(s.contains(text), "{s}");
        }
        assert!(!s.contains("other"));
    }
}
