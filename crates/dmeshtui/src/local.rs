use crate::MeshClient;
use anyhow::{Context, Result, ensure};
use mesh::{catalog::service_catalog_resolver, tagged::TaggedRecord};
use serde_json::Value;
use std::os::unix::fs::FileTypeExt;
use std::{path::PathBuf, time::Duration};
use tokio::runtime::Runtime;

fn socket_path_for(service: &str) -> PathBuf {
    let candidates = mesh::paths::service_socket_candidates(service);
    candidates
        .into_iter()
        .filter(|path| path.extension().is_some_and(|ext| ext == "fval"))
        .find(|path| path.metadata().is_ok_and(|m| m.file_type().is_socket()))
        .unwrap_or_else(|| mesh::paths::system_service_cbor_socket(service))
}

fn logical_destination(dest: &str) -> bool {
    !dest.is_empty()
        && dest.len() <= 253
        && dest.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        })
}

pub struct LocalMeshSocket {
    service: String,
    endpoint: Option<PathBuf>,
    gateway: Option<PathBuf>,
    remote: Option<String>,
    runtime: Runtime,
}

impl LocalMeshSocket {
    pub fn new(
        service: String,
        endpoint: Option<PathBuf>,
        gateway: Option<PathBuf>,
        remote: Option<String>,
    ) -> Result<Self> {
        mesh::catalog::validate_component(&service)?;
        let mut client = Self {
            service,
            endpoint: endpoint
                .or_else(|| std::env::var_os("DMESHTUI_MESH_SOCK").map(PathBuf::from)),
            gateway: gateway.or_else(|| {
                ["MESH_GATEWAY_SOCKET", "SSH_MESH_SOCKET"]
                    .into_iter()
                    .filter_map(std::env::var_os)
                    .map(PathBuf::from)
                    .find(|p| p.is_absolute())
            }),
            remote: None,
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?,
        };
        client.select_target(remote.as_deref())?;
        Ok(client)
    }

    pub fn select_target(&mut self, target: Option<&str>) -> Result<()> {
        if let Some(dest) = target {
            ensure!(
                logical_destination(dest),
                "Use a device name, FQDN or device ID; the mesh selects the route"
            );
            ensure!(
                self.endpoint.is_none(),
                "Use --gateway instead of a fixed service socket for remote calls"
            );
        }
        self.remote = target.map(str::to_owned);
        Ok(())
    }

    pub fn set_active_service(&mut self, service: &str) {
        self.service = service.to_owned();
    }

    pub fn label(&self) -> String {
        match (&self.remote, &self.endpoint) {
            (Some(dest), _) => format!("Via gateway → {dest}"),
            (_, Some(path)) => format!("FVal4 · {}", path.display()),
            _ => "Local · FVal4".into(),
        }
    }

    fn exchange(
        &self,
        mut request: TaggedRecord,
        service: &str,
        catalog: &mesh::tagged::TaggedCatalog,
    ) -> Result<Value> {
        if let Some(dest) = &self.remote {
            ensure!(
                request.to.is_none(),
                "A destination is already selected; use /local to change it"
            );
            request.to = Some(dest.clone().into());
        }
        if let Some(to) = &request.to {
            ensure!(
                to.as_str().is_some_and(logical_destination),
                "Expected a logical device destination"
            );
        }
        let directed = request.to.is_some();
        let socket = if directed {
            ensure!(self.endpoint.is_none(), "Directed calls require a gateway");
            self.gateway
                .clone()
                .unwrap_or_else(|| socket_path_for("ssh-mesh"))
        } else {
            self.endpoint
                .clone()
                .unwrap_or_else(|| socket_path_for(service))
        };
        request.id = Some(1.into());
        let wire = catalog.prepare_cbor_record(&request);
        let reply = self
            .runtime
            .block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(18),
                    mesh::rpc::call_seqpacket_record(&socket, &wire),
                )
                .await
            })
            .context("RPC timed out")?
            .with_context(|| {
                format!(
                    "{} FVal4 seqpacket {} unavailable",
                    if directed { "Gateway" } else { "Service" },
                    socket.display()
                )
            })?
            .context("Missing RPC reply")?;
        ensure!(reply.id == request.id, "Mismatched RPC reply");
        if let Some(err) = &reply.error {
            anyhow::bail!("{err}");
        }
        Ok(catalog.to_jsonl_response(&request, &reply))
    }

    pub fn wifi_call(&self, method: &str, args: Value) -> Result<Value> {
        let resolved = service_catalog_resolver().require("lmesh")?;
        let catalog = &resolved.catalog;
        ensure!(
            catalog.method(method).is_some(),
            "Missing lmesh method {method}"
        );
        let request = catalog.record_from_value(method, &args)?;
        let reply = self.exchange(request, "lmesh", catalog)?;
        reply.get("result").cloned().context("Missing Wi-Fi result")
    }
}

impl MeshClient for LocalMeshSocket {
    fn send_command(&mut self, line: &str) -> Result<String> {
        let (name, args) = line
            .trim()
            .split_once(char::is_whitespace)
            .unwrap_or((line.trim(), ""));
        let resolved = service_catalog_resolver().require(&self.service)?;
        let catalog = &resolved.catalog;
        let qualified = format!("{}.{name}", self.service);
        let method = if catalog.method(name).is_some() {
            name
        } else {
            &qualified
        };
        ensure!(
            catalog.method(method).is_some(),
            "Unknown method {name} in {}. Use /commands to select a service and method.",
            self.service
        );
        let request = if args.trim_start().starts_with('{') {
            catalog.record_from_value(method, &serde_json::from_str(args)?)?
        } else {
            catalog.parse_text(&format!("{method} {args}"))?
        };
        Ok(self.exchange(request, &self.service, catalog)?.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh::{seqpacket::UnixSeqpacketListener, wire::response_ok};
    use serde_json::json;

    #[test]
    fn local_and_directed_fval4_calls() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let socket = dir.path().join("test.fval");
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../lmesh/resources/schema.fval");
        let catalog = service_catalog_resolver().load_path("lmesh", path)?.catalog.clone();
        let mut client = LocalMeshSocket::new("lmesh".into(), Some(socket.clone()), None, None)?;
        assert!(client.select_target(Some("example.test")).is_err());
        let listener = {
            let _guard = client.runtime.enter();
            UnixSeqpacketListener::bind(&socket)?
        };
        let server = client.runtime.spawn(async move {
            for dest in [None, Some(json!("example.test"))] {
                let peer = listener.accept().await?;
                let (req, _) = peer.recv_fval_record().await?.unwrap();
                assert_eq!(req.to, dest);
                assert_eq!(req.component, mesh::tagged::NameOrTag::Tag(225));
                assert_eq!(req.method, mesh::tagged::NameOrTag::Tag(1));
                peer.send_fval_record(&response_ok(req.id.unwrap(), json!({"iface":"test"})), &[])
                    .await?;
            }
            Ok::<_, anyhow::Error>(())
        });
        let raw = catalog.parse_text("net.status iface=test")?;
        assert_eq!(
            client.exchange(raw, "lmesh", &catalog)?["result"]["iface"],
            "test"
        );
        client.gateway = client.endpoint.take();
        client.select_target(Some("example.test"))?;
        let request = catalog.record_from_value("net.status", &json!({"iface":"test"}))?;
        assert_eq!(
            client.exchange(request, "lmesh", &catalog)?["result"]["iface"],
            "test"
        );
        client.runtime.block_on(server)??;
        client.select_target(None)?;
        assert!(client.remote.is_none());
        Ok(())
    }
}
