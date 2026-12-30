use crate::MeshClient;
use anyhow::{Context, Result, ensure};
use mesh::{catalog::service_catalog_resolver, tagged::TaggedRecord};
use serde_json::Value;
use std::cell::RefCell;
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
    commands: RefCell<Vec<String>>,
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
            commands: RefCell::default(),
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

    fn route(&self, request: &mut TaggedRecord, service: &str) -> Result<PathBuf> {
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
        Ok(socket)
    }

    fn command(
        &self,
        service: &str,
        catalog: &mesh::tagged::TaggedCatalog,
        request: &TaggedRecord,
        stream: bool,
    ) -> String {
        let mut args = catalog.to_jsonl(request);
        let fields = args.as_object_mut().unwrap();
        let method = fields.remove("method").unwrap();
        fields.remove("id");
        let mut cmd = vec!["mesh".to_owned()];
        if stream {
            cmd.push("--stream".into());
        }
        let dest = if let Some(to) = request.to.as_ref().and_then(Value::as_str) {
            if let Some(path) = &self.gateway {
                cmd.extend(["--gateway".into(), path.display().to_string()]);
            }
            // Keep the logical destination in `to` (the CLI otherwise adds mesh://).
            format!("mesh://{to}")
        } else {
            self.endpoint
                .as_ref()
                .map(|p| format!("unix://{}", p.display()))
                .unwrap_or_else(|| service.to_string())
        };
        cmd.extend([dest, method.as_str().unwrap().into()]);
        for (key, v) in fields {
            let lower = key.to_ascii_lowercase();
            let value = if [
                "password",
                "passphrase",
                "secret",
                "token",
                "credential",
                "private_key",
                "psk",
                "api_key",
            ]
            .iter()
            .any(|s| lower.contains(s))
            {
                "<redacted>".into()
            } else {
                v.as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| v.to_string())
            };
            cmd.push(format!("{key}={value}"));
        }
        cmd.iter()
            .map(|s| shell_word(s))
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn exchange(
        &self,
        mut request: TaggedRecord,
        service: &str,
        catalog: &mesh::tagged::TaggedCatalog,
    ) -> Result<Value> {
        let socket = self.route(&mut request, service)?;
        self.commands
            .borrow_mut()
            .push(self.command(service, catalog, &request, false));
        let directed = request.to.is_some();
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
        reply.get("result").cloned().context("Missing lmesh result")
    }

    pub fn watch(&self, line: &str, stream: bool) -> Result<Watch> {
        let resolved = service_catalog_resolver().require(&self.service)?;
        self.start_watch(line, stream, resolved.catalog.clone())
    }

    fn start_watch(
        &self,
        line: &str,
        stream: bool,
        catalog: std::sync::Arc<mesh::tagged::TaggedCatalog>,
    ) -> Result<Watch> {
        let method = line
            .split_whitespace()
            .next()
            .context("Expected a method")?;
        ensure!(
            method != "trace.subscribe",
            "trace.subscribe only acknowledges capability"
        );
        ensure!(
            catalog.method(method).is_some(),
            "Unknown {method} on {}",
            self.service
        );
        ensure!(
            watchable(method, stream),
            "Expected read-only telemetry, net.status or a streaming subscription"
        );
        let mut request = catalog.parse_text(line)?;
        ensure!(
            request.to.is_none(),
            "Use /connect to select the watch target"
        );
        let path = self.route(&mut request, &self.service)?;
        let command = self.command(&self.service, &catalog, &request, stream);
        self.commands.borrow_mut().push(command.clone());
        let (tx, rx) = tokio::sync::mpsc::channel(32);
        let task = self.runtime.spawn(async move {
            let run = async {
                if stream {
                    let socket = mesh::seqpacket::UnixSeqpacket::connect(path).await?;
                    socket
                        .send_fval_record(&catalog.prepare_cbor_record(&request), &[])
                        .await?;
                    socket.shutdown_write()?;
                    while let Some(packet) = socket.recv_packet().await? {
                        ensure!(packet.fds.is_empty(), "unexpected file descriptors");
                        let reply = mesh::cbor::decode_flat_record(&packet.bytes)
                            .or_else(|_| mesh::cbor::decode_record(&packet.bytes))?;
                        if let Some(err) = reply.error {
                            anyhow::bail!("{err}");
                        }
                        let event = if reply.result.is_some() {
                            ensure!(
                                reply.id.is_none() || reply.id == request.id,
                                "Mismatched stream reply"
                            );
                            catalog.to_jsonl_response(&request, &reply)["result"].take()
                        } else {
                            catalog.to_jsonl(&reply)
                        };
                        tx.send(Ok(event)).await?;
                    }
                    anyhow::bail!("Stream closed");
                }
                let value = tokio::time::timeout(
                    Duration::from_secs(18),
                    watch_read(&path, &catalog, &request),
                )
                .await??;
                tx.send(Ok(value)).await?;
                Ok(())
            };
            let result: Result<()> = run.await;
            if let Err(e) = result {
                let _ = tx.send(Err(format!("{e:#}"))).await;
            }
        });
        Ok(Watch {
            command,
            rx,
            task,
            spec: line.into(),
            service: self.service.clone(),
        })
    }
}

pub fn watchable(method: &str, stream: bool) -> bool {
    if stream {
        return method != "trace.subscribe"
            && (method.ends_with(".subscribe")
                || method.ends_with(".watch")
                || method == "subscribe");
    }
    matches!(
        method,
        "net.status"
            | "telemetry.nan_status"
            | "telemetry.nan"
            | "telemetry.now"
            | "telemetry.wifi_link"
            | "telemetry.udp6"
            | "telemetry.battery"
            | "telemetry.quic"
            | "telemetry.quic_associations"
            | "telemetry.bearers"
            | "telemetry.memory"
            | "telemetry.power"
            | "telemetry.runtime"
            | "telemetry.device"
    )
}

async fn watch_read(
    path: &std::path::Path,
    catalog: &mesh::tagged::TaggedCatalog,
    request: &TaggedRecord,
) -> Result<Value> {
    let wire = catalog.prepare_cbor_record(request);
    let reply = mesh::rpc::call_seqpacket_record(path, &wire)
        .await?
        .context("Missing watch reply")?;
    ensure!(reply.id == request.id, "Mismatched watch reply");
    if let Some(err) = reply.error {
        anyhow::bail!("{err}");
    }
    Ok(catalog.to_jsonl_response(request, &reply)["result"].take())
}

fn shell_word(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./:=@,+-".contains(&b))
    {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

pub struct Watch {
    pub spec: String,
    pub service: String,
    pub command: String,
    pub rx: tokio::sync::mpsc::Receiver<Result<Value, String>>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Watch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MeshClient for LocalMeshSocket {
    fn poll(&mut self) -> Result<Vec<String>> {
        self.runtime.block_on(tokio::task::yield_now());
        Ok(self.commands.take())
    }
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
    fn watch_get_reads_once_using_native_fval() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let socket = dir.path().join("watch.sock.fval");
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../lmesh/resources/schema.fval");
        let catalog = service_catalog_resolver()
            .load_path("lmesh", path)?
            .catalog
            .clone();
        let client = LocalMeshSocket::new("lmesh".into(), Some(socket.clone()), None, None)?;
        let listener = {
            let _guard = client.runtime.enter();
            UnixSeqpacketListener::bind(&socket)?
        };
        assert!(
            client
                .start_watch("net.bssid_switch", false, catalog.clone())
                .is_err()
        );
        let mut read = client.start_watch("net.status iface=test", false, catalog.clone())?;
        assert!(read.command.contains("net.status iface=test"));
        client.runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(6), async {
                let peer = listener.accept().await?;
                let (req, _) = peer.recv_fval_record().await?.unwrap();
                assert_eq!(catalog.to_jsonl(&req)["iface"], "test");
                peer.send_fval_record(&response_ok(req.id.unwrap(), json!({"iface":"test"})), &[])
                    .await?;
                assert_eq!(read.rx.recv().await.unwrap().unwrap()["iface"], "test");
                assert!(read.rx.recv().await.is_none());
                Ok::<_, anyhow::Error>(())
            })
            .await?
        })
    }

    #[test]
    fn local_and_directed_fval4_calls() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let socket = dir.path().join("test.fval");
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../lmesh/resources/schema.fval");
        let catalog = service_catalog_resolver()
            .load_path("lmesh", path)?
            .catalog
            .clone();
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
        let quoted = catalog.record_from_value(
            "net.bssid_switch",
            &json!({"ssid":"Joe's $wifi","psk":"hidden"}),
        )?;
        let cmd = client.command("lmesh", &catalog, &quoted, false);
        assert!(cmd.contains("'ssid=Joe'\\''s $wifi'"), "{cmd}");
        assert!(!cmd.contains("hidden"));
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
