use super::{Client, shell::wrap_line};
use anyhow::{Context, Result, ensure};
use crossterm::event::KeyCode;
use dmeshtui::{
    commands::MeshCommand,
    local::{Watch, watchable},
};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::Stylize,
    text::Line,
    widgets::{Block, Paragraph},
};
use serde_json::Value;
use std::collections::{BTreeMap, VecDeque};

struct Choice {
    label: String,
    query: String,
    live: bool,
}

#[derive(Default)]
pub struct Panel {
    pub open: bool,
    target: String,
    next: usize,
    subscriptions: BTreeMap<usize, Watch>,
    read: Option<Watch>,
    service: String,
    choices: Vec<Choice>,
    selected: usize,
    pub browsing: bool,
    pub searching: bool,
    pub filter: String,
    pub notice: String,
    entries: VecDeque<String>,
    pub offset: usize,
    width: usize,
}

fn format_event(v: &Value) -> String {
    v.as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| v.to_string())
}

impl Panel {
    pub fn browse(&mut self, service: &str, commands: &[MeshCommand]) {
        self.browsing = true;
        self.searching = false;
        self.filter.clear();
        self.notice.clear();
        self.selected = 0;
        if self.service == service {
            return;
        }
        self.service = service.into();
        self.choices.clear();
        let methods = commands.iter().filter(|m| m.service == service);
        for m in methods {
            if m.params.iter().any(|p| p.required) {
                continue;
            }
            let live = watchable(&m.name, true);
            if !live && !watchable(&m.name, false) {
                continue;
            }
            let description = m.description.lines().next().unwrap_or("");
            self.choices.push(Choice {
                label: format!("{}  {description}", m.name),
                query: m.name.clone(),
                live,
            });
        }
    }
    fn matches(&self) -> Vec<&Choice> {
        let term = self.filter.to_lowercase();
        self.choices
            .iter()
            .filter(|c| {
                c.label.to_lowercase().contains(&term) || c.query.to_lowercase().contains(&term)
            })
            .collect()
    }
    fn active(&self, choice: &Choice) -> Option<usize> {
        self.subscriptions
            .iter()
            .find(|(_, w)| w.service == self.service && w.spec == choice.query)
            .map(|(id, _)| *id)
    }
    pub fn key(&mut self, key: KeyCode, client: &Client) -> Result<()> {
        self.notice.clear();
        if self.searching {
            match key {
                KeyCode::Esc => {
                    self.filter.clear();
                    self.searching = false;
                }
                KeyCode::Backspace => {
                    self.filter.pop();
                }
                KeyCode::Char(c) if !c.is_control() && self.filter.len() < 100 => {
                    self.filter.push(c)
                }
                KeyCode::Enter | KeyCode::Up | KeyCode::Down => {
                    self.searching = false;
                    return self.key(key, client);
                }
                _ => {}
            }
            self.selected = 0;
            return Ok(());
        }
        match key {
            KeyCode::Esc | KeyCode::Char('q') => self.open = false,
            KeyCode::Char('f') => {
                self.browsing = true;
                self.searching = true;
                self.filter.clear();
                self.selected = 0;
            }
            KeyCode::Left => self.browsing = true,
            KeyCode::Right => self.browsing = false,
            KeyCode::Up if self.browsing => self.selected = self.selected.saturating_sub(1),
            KeyCode::Down if self.browsing => {
                self.selected = (self.selected + 1).min(self.matches().len().saturating_sub(1))
            }
            KeyCode::Enter if self.browsing => {
                let matches = self.matches();
                let choice = matches.get(self.selected).context("No matching sources")?;
                let cmd = if let Some(id) = self.active(choice) {
                    format!("stop {id}")
                } else {
                    format!(
                        "{} {}",
                        if choice.live { "add" } else { "get" },
                        choice.query
                    )
                };
                self.command(&cmd, client)?;
            }
            KeyCode::Up => self.offset += 1,
            KeyCode::Down => self.offset = self.offset.saturating_sub(1),
            KeyCode::PageUp => self.offset += 8,
            KeyCode::PageDown => self.offset = self.offset.saturating_sub(8),
            KeyCode::End => self.offset = 0,
            KeyCode::Char('n') => self.command("get radio_telemetry.now", client)?,
            KeyCode::Char('x') => self.command("stop all", client)?,
            _ => {}
        }
        Ok(())
    }
    pub fn count(&self) -> usize {
        self.subscriptions.len()
    }
    fn push(&mut self, id: usize, text: String) {
        if self.entries.len() == 200 {
            self.entries.pop_front();
        }
        let entry = format!("[{id}] {text}");
        if self.offset > 0 {
            self.offset += wrap_line(&entry, self.width.max(1)).len();
        }
        self.entries.push_back(entry);
    }
    pub fn tick(&mut self, target: &str) {
        if self.target != target {
            *self = Self {
                target: target.into(),
                ..Self::default()
            };
        }
        let mut events = Vec::new();
        if let Some(read) = &mut self.read
            && let Ok(result) = read.rx.try_recv()
        {
            events.push((0, read.command.clone()));
            match result {
                Ok(v) => events.push((0, format_event(&v))),
                Err(e) => events.push((0, e)),
            }
            self.read = None;
        }
        self.subscriptions.retain(|id, watch| {
            while let Ok(result) = watch.rx.try_recv() {
                match result {
                    Ok(value) => events.push((*id, format_event(&value))),
                    Err(e) => {
                        events.push((*id, format!("{} stopped: {e}", watch.command)));
                        return false;
                    }
                }
            }
            !watch.rx.is_closed()
        });
        for (id, line) in events {
            self.push(id, line);
        }
    }

    pub fn command(&mut self, args: &str, client: &Client) -> Result<()> {
        fn split(s: &str) -> (&str, &str) {
            s.split_once(char::is_whitespace)
                .map(|(a, b)| (a, b.trim_start()))
                .unwrap_or((s, ""))
        }
        let (action, rest) = split(args);
        let (id, spec) = split(rest);
        let existing = || -> Result<usize> {
            let n = id
                .parse()
                .context("Use a subscription number from /watch list")?;
            ensure!(self.subscriptions.contains_key(&n), "No watch {n}");
            Ok(n)
        };
        match action {
            "" | "list" if rest.is_empty() => {}
            "get" => {
                ensure!(self.read.is_none(), "Get in progress");
                self.read = Some(client.watch(rest, false)?);
            }
            "clear" if rest.is_empty() => self.entries.clear(),
            "stop" if rest == "all" => self.subscriptions.clear(),
            "stop" if spec.is_empty() => {
                self.subscriptions.remove(&existing()?);
            }
            "add" | "stream" | "set" => {
                let (id, query) = if action == "set" {
                    (existing()?, spec)
                } else {
                    ensure!(self.count() < 8, "Stop a watch first (maximum 8)");
                    (self.next + 1, rest)
                };
                let query = query.strip_prefix("stream ").unwrap_or(query).trim();
                ensure!(
                    watchable(query.split_whitespace().next().unwrap_or(""), true),
                    "Use /watch get {query} for a single read"
                );
                let watch = client.watch(query, true)?;
                self.next = self.next.max(id);
                self.subscriptions.insert(id, watch);
            }
            _ => anyhow::bail!(
                "Use /watch list | add METHOD [args] | get METHOD | set ID METHOD [args] | stop ID|all | clear"
            ),
        }
        self.offset = 0;
        self.open = true;
        Ok(())
    }

    pub fn draw(&mut self, frame: &mut Frame, area: Rect) {
        let area = if self.browsing {
            let [picker, feed] = Layout::vertical([
                Constraint::Length((area.height * 2 / 3).clamp(3, 12)),
                Constraint::Min(0),
            ])
            .areas(area);
            let matches = self.matches();
            let visible = picker.height.saturating_sub(2) as usize;
            let start = self.selected.saturating_add(1).saturating_sub(visible);
            let mut lines = Vec::new();
            for (index, c) in matches.iter().enumerate().skip(start).take(visible) {
                let label = if let Some(id) = self.active(c) {
                    format!("[{id}] ON")
                } else if c.live {
                    "Watch".into()
                } else {
                    "Get".into()
                };
                let text = format!(" {label:<7} {}", c.label);
                lines.push(if index == self.selected {
                    Line::from(text).black().on_yellow()
                } else {
                    Line::from(text)
                });
            }
            if matches.is_empty() {
                lines.push(Line::from(" No matching sources · f to search again"));
            }
            let title = format!(
                " {} · sources {}/{} · {} ",
                self.service,
                if matches.is_empty() {
                    0
                } else {
                    self.selected + 1
                },
                matches.len(),
                self.filter
            );
            frame.render_widget(
                Paragraph::new(lines).block(Block::bordered().title(title)),
                picker,
            );
            feed
        } else {
            area
        };
        let width = area.width.saturating_sub(2).max(1) as usize;
        self.width = width;
        let height = area.height.saturating_sub(2) as usize;
        let mut rows = Vec::new();
        if self.read.is_some() {
            rows.push(Line::from(" Getting result…").cyan());
        }
        for (id, w) in &self.subscriptions {
            for line in wrap_line(&format!("[{id}] {}", w.command), width) {
                rows.push(Line::from(line).cyan());
            }
        }
        // Pin the commands when they fit; on small screens scroll them with the feed.
        let header = if rows.len() >= height {
            std::mem::take(&mut rows)
        } else {
            Vec::new()
        };
        let available = height.saturating_sub(rows.len());
        let tail: Vec<_> = self
            .entries
            .iter()
            .rev()
            .flat_map(|entry| wrap_line(entry, width).into_iter().rev().map(Line::from))
            .chain(header.into_iter().rev())
            .take(available + self.offset)
            .collect();
        self.offset = self.offset.min(tail.len().saturating_sub(available));
        rows.extend(tail.into_iter().skip(self.offset).rev());
        let title = format!(
            " Watch · {} subscriptions · {} recent · ↑{} ",
            self.count(),
            self.entries.len(),
            self.offset
        );
        frame.render_widget(
            Paragraph::new(rows).block(Block::bordered().title(title)),
            area,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picker_separates_get_from_watch_and_filters_methods() {
        let tool = |name: &str| MeshCommand {
            name: name.into(),
            service: "lmesh".into(),
            primary: true,
            description: String::new(),
            group: String::new(),
            params: vec![],
        };
        let mut panel = Panel::default();
        panel.browse(
            "lmesh",
            &[
                "custom.subscribe",
                "trace.subscribe",
                "net.bssid_switch",
                "radio_telemetry.now",
            ]
            .map(tool),
        );
        assert!(panel.matches()[0].live);
        assert!(
            panel
                .matches()
                .iter()
                .any(|c| !c.live && c.query == "radio_telemetry.now")
        );
        assert!(
            !panel
                .matches()
                .iter()
                .any(|c| matches!(c.query.as_str(), "trace.subscribe" | "net.bssid_switch"))
        );
        panel.filter = "CUSTOM".into();
        assert_eq!(panel.matches().len(), 1);
        assert_eq!(panel.matches()[0].query, "custom.subscribe");
    }

    #[test]
    fn feed_is_bounded_and_target_scoped() {
        let mut panel = Panel::default();
        panel.tick("local");
        panel.width = 40;
        for i in 0..205 {
            panel.push(1, i.to_string());
        }
        assert_eq!(panel.entries.len(), 200);
        assert_eq!(panel.entries[0], "[1] 5");
        panel.offset = 2;
        panel.push(1, "new".into());
        assert_eq!(panel.offset, 3);
        panel.tick("peer");
        assert!(panel.entries.is_empty());
        assert_eq!(panel.offset, 0);
    }
}
