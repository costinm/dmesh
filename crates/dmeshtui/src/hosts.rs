//! Passive, display-only projection of peer configuration and discovery files.
use ratatui::{
    Frame,
    style::{Color, Style},
    widgets::{Block, List, ListState},
};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Default, Deserialize)]
struct Identity {
    name: Option<String>,
    domain: Option<String>,
}

#[derive(Deserialize)]
struct Document {
    #[serde(flatten)]
    direct: Identity,
    identity: Option<Identity>,
    device_id: Option<String>,
    fqdn: Option<String>,
    last_seen_ms: Option<u64>,
}

impl Document {
    fn destination(&self) -> Option<String> {
        let nested = self.identity.as_ref();
        let name = self.direct.name.as_ref().or_else(|| nested?.name.as_ref());
        let domain = self
            .direct
            .domain
            .as_ref()
            .or_else(|| nested?.domain.as_ref());
        self.fqdn
            .clone()
            .or_else(|| match (name, domain) {
                (Some(n), Some(d)) if !d.is_empty() => Some(format!("{n}.{d}")),
                _ => name.cloned(),
            })
            .or_else(|| self.device_id.clone())
            .filter(|s| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
            })
    }
}

#[derive(Default)]
struct Inventory {
    configured: std::collections::BTreeSet<String>,
    observed: BTreeMap<(String, String), u64>,
}

impl Inventory {
    fn read(&mut self, dir: &Path, discovery: bool, nested: bool) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let mut path = entry.path();
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                if nested {
                    continue;
                }
                if discovery {
                    self.read(&path, true, true);
                    continue;
                }
                path.push("device.toml");
            }
            if !path
                .symlink_metadata()
                .is_ok_and(|m| m.is_file() && m.len() <= 1024 * 1024)
            {
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            let doc: Option<Document> = match path.extension().and_then(|s| s.to_str()) {
                Some("json") => serde_json::from_str(&text).ok(),
                Some("toml") if !discovery => toml::from_str(&text).ok(),
                _ => None,
            };
            let Some(doc) = doc else { continue };
            let Some(dest) = doc.destination() else {
                continue;
            };
            if discovery || doc.last_seen_ms.is_some() {
                let Some(id) = doc
                    .device_id
                    .filter(|id| !id.is_empty() && id.bytes().all(|c| c.is_ascii_hexdigit()))
                else {
                    continue;
                };
                let seen = self.observed.entry((dest, id)).or_default();
                *seen = (*seen).max(doc.last_seen_ms.unwrap_or_default());
            } else {
                self.configured.insert(dest);
            }
        }
    }
}

pub struct Picker {
    rows: Vec<(String, String)>,
    pub state: ListState,
}

fn path(key: &str) -> Option<PathBuf> {
    env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

impl Picker {
    pub fn load() -> Self {
        let mut inventory = Inventory::default();
        let base = path("SSH_BASEDIR")
            .unwrap_or_else(|| mesh::paths::AppPaths::for_accessible_app("ssh-mesh").etc);
        if let Some(dirs) = env::var_os("SSH_MESH_PEERS_DIR") {
            for dir in env::split_paths(&dirs) {
                inventory.read(&dir, false, false);
            }
        } else {
            inventory.read(&base.join("peers"), false, false);
            if let Some(config) = path("SSH_MESH_CONFIG") {
                inventory.read(&config.join("peers"), false, false);
            }
            if let Some(home) = path("HOME") {
                for dir in ["devices", "nodes"] {
                    inventory.read(&home.join(".config/dmesh").join(dir), false, false);
                }
            }
        }
        let shared = path("DMESH_DISCOVERY_DIR");
        let files = path("SSH_MESH_FILES_DIR").unwrap_or_else(|| base.join("files"));
        let mesh = path("SSH_MESH_DISCOVERY_DIR")
            .or(shared.clone())
            .unwrap_or_else(|| files.join("discovery"));
        let local = path("LMESH_DISCOVERY_DIR")
            .or(shared)
            .unwrap_or_else(|| "/run/mesh/lmesh/discovery".into());
        inventory.read(&mesh, true, false);
        if local != mesh {
            inventory.read(&local, true, false);
        }
        let mut rows: Vec<_> = inventory
            .configured
            .into_iter()
            .map(|d| (format!("Configured  {d}"), d))
            .collect();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        for ((dest, id), seen) in inventory.observed {
            let age = if seen == 0 || seen > now {
                "unknown".into()
            } else {
                format!("{}s ago", (now - seen) / 1000)
            };
            let identity = if dest == id {
                id
            } else {
                format!("{dest}  ·  {id}")
            };
            rows.push((format!("Observed    {identity}  ·  last seen {age}"), dest));
        }
        Self {
            rows,
            state: ListState::default().with_selected(Some(0)),
        }
    }

    pub fn selected(&self) -> Option<&str> {
        Some(&self.rows.get(self.state.selected()?)?.1)
    }

    pub fn height(&self) -> u16 {
        2 + self.rows.len().clamp(1, 9) as u16
    }

    pub fn draw(&mut self, frame: &mut Frame, area: ratatui::layout::Rect) {
        let block = Block::bordered()
            .title(" Hosts · r refresh · /connect NAME for manual selection ")
            .title_bottom(" Observations may be stale ");
        if self.rows.is_empty() {
            frame.render_widget(
                ratatui::widgets::Paragraph::new("No readable destinations.").block(block),
                area,
            );
            return;
        }
        let list = List::new(self.rows.iter().map(|(label, _)| label.as_str()))
            .block(block)
            .highlight_style(Style::default().bg(Color::Yellow).fg(Color::Black));
        frame.render_stateful_widget(list, area, &mut self.state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn configuration_and_observations_are_separate() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir(root.join("lmesh")).unwrap();
        fs::write(
            root.join("lmesh/device.toml"),
            "[identity]\nname='host'\ndomain='example'\nsecret='private'",
        )
        .unwrap();
        for (file, time) in [("peer.json", 100), ("lmesh/peer.json", 200)] {
            fs::write(root.join(file),serde_json::json!({"device_id":"abcdef","identity":{"name":"host","domain":"example"},"last_seen_ms":time,"endpoint":"ssh://ignored"}).to_string()).unwrap();
        }
        let mut inv = Inventory::default();
        inv.read(root, false, false);
        inv.read(root, true, false);
        assert_eq!(
            inv.configured.into_iter().collect::<Vec<_>>(),
            ["host.example"]
        );
        assert_eq!(
            inv.observed,
            BTreeMap::from([(("host.example".into(), "abcdef".into()), 200)])
        );
    }
}
