use super::Client;
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use crossterm::event::KeyCode;
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Style, Stylize},
    text::Line,
    widgets::{Block, Paragraph, Row, Table, TableState, Wrap},
};
use serde_json::{Value, json};

#[derive(Default)]
pub struct View {
    link: Value,
    rows: Vec<Value>,
    recommended: Option<String>,
    selected: usize,
    advanced: bool,
    confirming: bool,
    note: String,
    action: &'static str,
}

pub(super) fn field(v: &Value, name: &str) -> String {
    match &v[name] {
        Value::Null => "—".into(),
        Value::String(s) => s.replace(char::is_control, " "),
        Value::Bool(b) => if *b { "on" } else { "off" }.into(),
        other => other.to_string(),
    }
}

fn mac(v: &Value) -> Option<String> {
    address(&v["bssid"])
}

pub(super) fn address(value: &Value) -> Option<String> {
    let s = value.as_str()?;
    let hex = if let Some(data) = s.strip_prefix("base64:") {
        STANDARD
            .decode(data)
            .ok()?
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    } else {
        s.trim_start_matches("hex:").replace(':', "").to_lowercase()
    };
    if hex.len() != 12 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(
        (0..12)
            .step_by(2)
            .map(|i| &hex[i..i + 2])
            .collect::<Vec<_>>()
            .join(":"),
    )
}

fn destination(row: &Value) -> Result<Value> {
    let ssid = row["ssid"].as_str().unwrap_or_default();
    ensure!(
        !ssid.is_empty()
            && !ssid.starts_with("base64:")
            && !ssid.starts_with("hex:")
            && !ssid.chars().any(char::is_control),
        "Choose a named network with a saved profile"
    );
    let bssid = mac(row).ok_or_else(|| anyhow::anyhow!("Invalid access point address"))?;
    Ok(json!({"ssid":ssid,"bssid":bssid,"pin":false}))
}

impl View {
    pub fn confirming(&self) -> bool {
        self.confirming
    }

    pub fn height(&self, width: u16) -> u16 {
        let details = if self.advanced { 3 } else { 0 };
        let table = if self.rows.is_empty() {
            0
        } else {
            1 + self.rows.len().min(8) as u16
        };
        4 + details + table + self.note_height(width)
    }

    fn note_height(&self, width: u16) -> u16 {
        let columns = width.saturating_sub(2).max(1) as usize;
        (Line::from(self.note.as_str()).width().div_ceil(columns) as u16).clamp(1, 5)
    }

    pub fn archive(&self, model: &mut dmeshtui::UiModel) {
        // A previous result is read-only. Never retain an actionable confirmation.
        model.push_user(format!("Wi-Fi · {} · {}", self.action, model.title));
        let mut lines = Vec::new();
        if !self.link.is_null() {
            lines.push(format!(
                "{} · {} · {} · {} dBm · {}",
                field(&self.link, "hostname"),
                field(&self.link, "state"),
                field(&self.link, "ssid"),
                field(&self.link, "rssi_dbm"),
                field(&self.link, "ipv4")
            ));
        }
        if !self.rows.is_empty() {
            lines.push(format!("{:<24} {:>5} {:>4}  BSSID", "Network", "dBm", "Ch"));
            for r in &self.rows {
                lines.push(format!(
                    "{:<24.24} {:>5} {:>4}  {}",
                    field(r, "ssid"),
                    signal(r),
                    field(r, "channel"),
                    mac(r).unwrap_or_default()
                ));
            }
        }
        if !self.confirming {
            lines.push(self.note.clone());
        }
        model.push_system(lines.join("\n"));
    }

    pub fn open(action: &str, client: &mut Client) -> Result<Self> {
        let key = match action {
            "" | "status" | "advanced" => 'r',
            "cached" => 'c',
            "scan" => 's',
            "best" => 'b',
            _ => anyhow::bail!("Usage: /wifi [status|advanced|cached|scan|best]"),
        };
        let mut view = Self {
            advanced: action == "advanced",
            ..Self::default()
        };
        view.key(KeyCode::Char(key), client);
        Ok(view)
    }

    fn run(&mut self, key: KeyCode, client: &mut Client) -> Result<()> {
        let confirmed = std::mem::take(&mut self.confirming);
        if confirmed {
            if key != KeyCode::Char('y') {
                self.note = "Cancelled. No changes made.".into();
                return Ok(());
            }
            let ap = destination(&self.rows[self.selected])?;
            self.action = "Connect";
            self.rows.clear();
            self.link = Value::Null;
            let result = client.wifi_call("net.bssid_switch", ap.clone())?;
            ensure!(result["ok"] == true, "Switch was not confirmed");
            self.link = client.wifi_call("net.status", json!({}))?;
            ensure!(
                self.link["state"] == "sta"
                    && self.link["ssid"] == ap["ssid"]
                    && mac(&self.link) == mac(&ap),
                "Requested connection not verified"
            );
            self.note = "Connection verified".into();
            return Ok(());
        }
        match key {
            KeyCode::Char('a') => self.advanced = !self.advanced,
            KeyCode::Up => self.selected = self.selected.saturating_sub(1),
            KeyCode::Down => {
                self.selected = (self.selected + 1).min(self.rows.len().saturating_sub(1))
            }
            KeyCode::Enter if !self.rows.is_empty() => {
                let ap = destination(&self.rows[self.selected])?;
                ensure!(
                    self.link["state"] != "sta" || mac(&self.link) != mac(&ap),
                    "Already connected"
                );
                self.note = format!(
                    "Connect {} to {} ({})? Uses a saved profile. May interrupt SSH.",
                    field(&self.link, "hostname"),
                    field(&ap, "ssid"),
                    field(&ap, "bssid")
                );
                self.confirming = true;
            }
            KeyCode::Char(action @ ('r' | 's' | 'c' | 'b')) => {
                self.action = match action {
                    's' => "Scan",
                    'c' => "Cached networks",
                    'b' => "Best access point",
                    _ => "Status",
                };
                self.rows.clear();
                self.selected = 0;
                self.recommended = None;
                self.link = Value::Null;
                self.link = client.wifi_call("net.status", json!({}))?;
                if action == 'r' {
                    self.note = "c Cached networks · s Fresh scan · b Compare access points".into();
                } else if action == 'b' {
                    let r =
                        client.wifi_call("net.bssid_check", json!({"fresh":true,"apply":false}))?;
                    self.note = format!(
                        "{} · {} · current {} / best {} dBm · no switch requested",
                        field(&r, "ssid"),
                        field(&r, "reason").replace('_', " "),
                        field(&r, "current_rssi_dbm"),
                        field(&r, "best_rssi_dbm")
                    );
                    self.rows = r["candidates"].as_array().cloned().unwrap_or_default();
                    if r["should_switch"] == true {
                        self.recommended = r["best_bssid"].as_str().map(str::to_ascii_lowercase);
                        if let Some(best) = &self.recommended {
                            self.selected = self
                                .rows
                                .iter()
                                .position(|r| mac(r).as_ref() == Some(best))
                                .unwrap_or(0);
                        }
                    }
                } else {
                    let r = client.wifi_call(
                        "net.wifi_scan",
                        json!({"fresh":action=='s',"last_results":action=='c'}),
                    )?;
                    self.rows = r["entries"].as_array().cloned().unwrap_or_default();
                    self.note = format!(
                        "{} · {} of {} access points · newest {} ms ago",
                        if r["fresh"] == true {
                            "New scan"
                        } else {
                            "Cached"
                        },
                        self.rows.len(),
                        field(&r, "total_aps"),
                        field(&r, "age_ms")
                    );
                }
            }
            _ => {}
        }
        Ok(())
    }
    pub fn key(&mut self, key: KeyCode, client: &mut Client) -> bool {
        if !self.confirming && matches!(key, KeyCode::Esc | KeyCode::Char('q')) {
            return false;
        }
        let switching = self.confirming && key == KeyCode::Char('y');
        if let Err(e) = self.run(key, client) {
            self.note = format!(
                "{e}{}",
                if switching {
                    " · Refresh status before retrying."
                } else {
                    ""
                }
            );
        }
        true
    }
}

pub(super) fn signal(row: &Value) -> String {
    field(
        row,
        if row["signal_dbm"].is_null() {
            "rssi_dbm"
        } else {
            "signal_dbm"
        },
    )
}

pub fn draw(frame: &mut Frame<'_>, v: &View, area: Rect) {
    let count = if v.rows.is_empty() {
        String::new()
    } else {
        format!(" · {}/{} · ● current  ★ best", v.selected + 1, v.rows.len())
    };
    let block = Block::bordered()
        .title(format!(" Wi-Fi · {}{count} ", v.action))
        .cyan();
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let f = |key| field(&v.link, key);
    let mut lines = vec![
        Line::from(format!(
            " {} · {} · {} · {} dBm",
            f("hostname"),
            f("iface"),
            f("state"),
            f("rssi_dbm")
        )),
        Line::from(format!(
            " {}   {}   Ch {}   {}",
            f("ssid"),
            f("bssid"),
            f("channel"),
            f("ipv4")
        ))
        .green(),
    ];
    if v.advanced {
        lines.extend([
            Line::from(format!(
                " IPv6 {}   Gateway {}",
                f("link_local_v6"),
                f("gateway_v4")
            )),
            Line::from(format!(
                " {} MHz   Power save {}   Fallback {}   AP {}",
                f("freq_mhz"),
                f("power_save"),
                f("fallback_active"),
                f("ap_iface")
            )),
            Line::from(format!(
                " Roaming {}   Last check: {}",
                f("roam_enabled"),
                f("last_roam_reason").replace('_', " ")
            )),
        ]);
    }
    let [content, msg] = Layout::vertical([
        Constraint::Min(0),
        Constraint::Length(v.note_height(area.width)),
    ])
    .areas(inner);
    let [top, list] = Layout::vertical([
        Constraint::Length(
            (lines.len() as u16).min(content.height.saturating_sub(if v.rows.is_empty() {
                0
            } else {
                2
            })),
        ),
        Constraint::Min(0),
    ])
    .areas(content);
    frame.render_widget(Paragraph::new(lines), top);
    frame.render_widget(
        Paragraph::new(v.note.replace(char::is_control, " "))
            .yellow()
            .wrap(Wrap { trim: true }),
        msg,
    );
    if v.rows.is_empty() || list.is_empty() {
        return;
    }
    let rows = v.rows.iter().map(|r| {
        let addr = mac(r);
        let current = v.link["state"] == "sta" && addr.is_some() && addr == mac(&v.link);
        Row::new([
            if current {
                "●".to_string()
            } else if addr.is_some() && addr == v.recommended {
                "★".to_string()
            } else {
                String::new()
            },
            if r["ssid"] == "" {
                "Hidden network".into()
            } else {
                field(r, "ssid")
            },
            signal(r),
            field(r, "channel"),
            addr.unwrap_or_default(),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(1),
            Constraint::Fill(1),
            Constraint::Length(5),
            Constraint::Length(4),
            Constraint::Length(17),
        ],
    )
    .header(Row::new(["", "Network", "dBm", "Ch", "BSSID"]).cyan())
    .row_highlight_style(Style::default().bg(Color::Blue).fg(Color::White));
    frame.render_stateful_widget(
        table,
        list,
        &mut TableState::default().with_selected(Some(v.selected)),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selected_access_point_keeps_exact_ssid_and_does_not_pin() {
        let row = json!({"ssid":"Office Upstairs","bssid":"base64:AAECAwQF"});
        assert_eq!(
            destination(&row).unwrap(),
            json!({"ssid":"Office Upstairs","bssid":"00:01:02:03:04:05","pin":false})
        );
        assert!(destination(&json!({"ssid":"","bssid":"base64:AAECAwQF"})).is_err());
        assert!(destination(&json!({"ssid":"Office","bssid":"bad"})).is_err());
    }
}
