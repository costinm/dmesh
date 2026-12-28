use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct ToolCommand {
    pub name: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub group: String,
    #[serde(default, rename = "x-ui-visibility")]
    pub visibility: String,
    #[serde(default, alias = "inputSchema")]
    pub input_schema: serde_json::Value,
}

#[derive(Debug, Clone)]
pub struct MeshCommand {
    pub name: String,
    pub primary: bool,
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
            primary: tool.visibility == "default",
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

#[derive(Debug, Clone)]
pub struct ServiceInfo {
    pub name: String,
}

#[cfg(feature = "terminal")]
pub fn discover_commands() -> (Vec<MeshCommand>, Vec<ServiceInfo>) {
    let resolver = mesh::catalog::service_catalog_resolver();
    let mut commands = Vec::new();
    let mut services = Vec::new();
    for name in resolver.list_components() {
        let Some(Ok(resolved)) = resolver.resolve(&name) else {
            continue;
        };
        let Some(tools) = resolved.tools.as_array() else {
            continue;
        };
        services.push(ServiceInfo { name: name.clone() });
        for tool in tools {
            if let Ok(tool) = ToolCommand::deserialize(tool)
                && resolved.catalog.method(&tool.name).is_some()
            {
                commands.push(MeshCommand::from_tool(tool, &name));
            }
        }
    }
    commands
        .sort_by(|a, b| (&a.service, !a.primary, &a.name).cmp(&(&b.service, !b.primary, &b.name)));
    (commands, services)
}

#[cfg(all(test, feature = "terminal"))]
mod tests {
    use super::*;
    #[test]
    fn lmesh_palette_reads_generated_inputs() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../lmesh/resources/schema.fval");
        let catalog = mesh::catalog::service_catalog_resolver().load_path("lmesh", path).unwrap();
        let tools = catalog.tools.as_array().unwrap();
        let tool = tools.iter().find(|t| t["name"] == "net.status").unwrap();
        let cmd = MeshCommand::from_tool(ToolCommand::deserialize(tool).unwrap(), "lmesh");
        assert!(cmd.primary);
        assert_eq!(cmd.params[0].name, "iface");
        assert!(!cmd.params[0].required);
    }
}
