use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
pub struct ToolCommand {
    pub name: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub input_schema: serde_json::Value,
}

#[derive(Debug, Clone)]
pub struct MeshCommand {
    pub name: String,
    pub description: String,
    pub service: String,
    pub group: String,
    pub params: Vec<CommandParam>,
}

#[derive(Debug, Clone)]
pub struct CommandParam {
    pub name: String,
    pub required: bool,
    pub param_type: String,
    pub description: String,
}

impl MeshCommand {
    pub fn from_tool(tool: ToolCommand, service: impl Into<String>) -> Self {
        let params = parse_input_schema(&tool.input_schema);
        Self {
            name: tool.name,
            description: tool.description,
            service: service.into(),
            group: tool.group,
            params,
        }
    }
}

fn parse_input_schema(schema: &serde_json::Value) -> Vec<CommandParam> {
    let mut params = Vec::new();
    if let Some(props) = schema.get("properties").and_then(|v| v.as_object()) {
        let required: Vec<String> = schema
            .get("required")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        for (name, prop) in props {
            if let Some(obj) = prop.as_object() {
                let param_type = obj
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("string")
                    .to_owned();
                let description = obj
                    .get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                let required = required.contains(name);
                params.push(CommandParam {
                    name: name.clone(),
                    required,
                    param_type,
                    description,
                });
            }
        }
    }
    params
}

fn load_tools_from_path(path: &Path) -> Vec<ToolCommand> {
    let Ok(content) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    if let Ok(tools) = serde_json::from_str::<Vec<ToolCommand>>(&content) {
        return tools;
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&content) {
        if let Some(arr) = val.get("tools").and_then(|t| t.as_array()) {
            if let Ok(tools) =
                serde_json::from_value::<Vec<ToolCommand>>(serde_json::Value::Array(arr.clone()))
            {
                return tools;
            }
        }
    }
    Vec::new()
}

#[derive(Debug, Clone)]
pub struct ServiceInfo {
    pub name: String,
    pub connected: bool,
    pub socket_path: PathBuf,
}

fn socket_path_for(service: &str) -> PathBuf {
    PathBuf::from(format!("/run/mesh/{}/mesh.sock", service))
}

pub fn discover_services(cwd: &Path) -> Vec<ServiceInfo> {
    let tools_dir = cwd.join(".dmeshtui");
    let mut services = Vec::new();

    if let Ok(entries) = std::fs::read_dir(&tools_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let tools_json = path.join("tools.json");
            if !tools_json.exists() {
                continue;
            }
            let sock = socket_path_for(name);
            services.push(ServiceInfo {
                name: name.to_string(),
                connected: sock.exists(),
                socket_path: sock,
            });
        }
    }

    services.sort_by(|a, b| a.name.cmp(&b.name));
    services
}

fn schema_roots_with<F>(mut env: F) -> Vec<PathBuf>
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    if let Some(dir) = env("MESH_SCHEMA_DIR").filter(|val| !val.is_empty()) {
        let roots: Vec<PathBuf> = std::env::split_paths(&dir)
            .filter(|path| !path.as_os_str().is_empty())
            .collect();
        if !roots.is_empty() {
            return roots;
        }
    }
    let mut roots = Vec::new();
    if let Some(home) = env("HOME").filter(|val| !val.is_empty()) {
        roots.push(PathBuf::from(home).join("var").join("schemas"));
    }
    roots.push(PathBuf::from("/var/schemas"));
    roots
}

fn resolve_tools_in_component_dir(comp_dir: &Path) -> Option<PathBuf> {
    let entries = std::fs::read_dir(comp_dir).ok()?;
    let mut best_ver: Option<(Option<u64>, String, PathBuf)> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let tools_json = path.join("tools.json");
        if !tools_json.is_file() {
            continue;
        }
        let parsed = name.parse::<u64>().ok();
        let better = match &best_ver {
            None => true,
            Some((best_num, best_name, _)) => match (parsed, best_num) {
                (Some(n), Some(bn)) => n > *bn || (n == *bn && name > *best_name),
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => name > *best_name,
            },
        };
        if better {
            best_ver = Some((parsed, name, tools_json));
        }
    }
    if let Some((_, _, path)) = best_ver {
        return Some(path);
    }
    let direct = comp_dir.join("tools.json");
    direct.is_file().then_some(direct)
}

fn discover_commands_from_roots(roots: &[PathBuf]) -> Vec<MeshCommand> {
    let mut seen_services = std::collections::HashSet::new();
    let mut commands = Vec::new();
    for root in roots {
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name.starts_with('.') || seen_services.contains(&name) {
                continue;
            }
            if let Some(tools_json) = resolve_tools_in_component_dir(&path) {
                seen_services.insert(name.clone());
                for tool in load_tools_from_path(&tools_json) {
                    commands.push(MeshCommand::from_tool(tool, &name));
                }
            }
        }
    }
    commands
}

pub fn discover_commands(cwd: &Path) -> Vec<MeshCommand> {
    let roots = schema_roots_with(|key| std::env::var_os(key));
    let mut commands = discover_commands_from_roots(&roots);

    if commands.is_empty() {
        let tools_dir = cwd.join(".dmeshtui");
        if let Ok(entries) = std::fs::read_dir(&tools_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let tools_json = path.join("tools.json");
                if !tools_json.exists() {
                    continue;
                }
                for tool in load_tools_from_path(&tools_json) {
                    commands.push(MeshCommand::from_tool(tool, name));
                }
            }
        }
    }

    commands.sort_by(|a, b| a.service.cmp(&b.service).then_with(|| a.name.cmp(&b.name)));
    commands
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_cache_discovery_picks_highest_version_tools_json() {
        let tmp = std::env::temp_dir().join(format!("dmeshtui-schema-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("lmesh/1")).unwrap();
        std::fs::create_dir_all(tmp.join("lmesh/2")).unwrap();
        std::fs::write(
            tmp.join("lmesh/1/tools.json"),
            r#"[{"name":"lmesh.old","description":"old"}]"#,
        )
        .unwrap();
        std::fs::write(
            tmp.join("lmesh/2/tools.json"),
            r#"[{"name":"lmesh.status","description":"new"}]"#,
        )
        .unwrap();

        let cmds = discover_commands_from_roots(std::slice::from_ref(&tmp));
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].name, "lmesh.status");
        assert_eq!(cmds[0].service, "lmesh");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
