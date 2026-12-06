//! Standalone `mesh-uart` service daemon exposing `uart` (211) and CBOR-over-PPP
//! UART forwarding over a Unix socket (`SOCK_SEQPACKET` `.sock.cbor` or `SOCK_STREAM`).

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use mesh::paths::AppPaths;
use mesh::seqpacket::UnixSeqpacketListener;
use mesh::server::take_activated_unix_listener;
use mesh_uart::{UartService, serve_seqpacket_listener, serve_stream_listener};
use tracing::info;

#[derive(Debug, Parser)]
#[command(name = "mesh-uart", about = "DMesh host UART management and CBOR/PPP bridge")]
struct Cli {
    /// Unix socket path to listen on (defaults to `/run/mesh/mesh-uart/mesh.sock.cbor`).
    #[arg(long)]
    socket: Option<PathBuf>,
    /// Optional default serial device path when non-`uart` component records arrive.
    #[arg(long)]
    port: Option<String>,
    /// Optional physical baud rate for `--port`.
    #[arg(long)]
    baud: Option<u32>,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let default_port = cli.port.or_else(|| {
        std::env::var("MESH_UART_PORT")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    });
    let default_baud = match cli.baud {
        Some(b) => Some(b),
        None => std::env::var("MESH_UART_BAUD")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(|v| v.parse::<u32>())
            .transpose()
            .context("parse MESH_UART_BAUD")?,
    };
    let socket_override = cli.socket.or_else(|| {
        std::env::var("MESH_UART_SOCKET")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    let service = Arc::new(UartService::new(default_port, default_baud));

    if let Some(listener) = take_activated_unix_listener()
        .map_err(|err| anyhow::anyhow!("adopt activated UART Unix listener: {err}"))?
    {
        info!("mesh-uart serving activated Unix stream listener");
        return serve_stream_listener(listener, service).await;
    }

    let socket_path = match socket_override {
        Some(path) => path,
        None => {
            let paths = AppPaths::for_app("mesh-uart");
            PathBuf::from(format!("{}.cbor", paths.mesh_socket().display()))
        }
    };
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create socket directory {}", parent.display()))?;
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(&socket_path);
    }

    let is_cbor = socket_path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.ends_with(".cbor"));
    if is_cbor {
        let listener = UnixSeqpacketListener::bind(&socket_path)?;
        info!(path = %socket_path.display(), "mesh-uart listening (SOCK_SEQPACKET)");
        serve_seqpacket_listener(listener, service).await
    } else {
        let listener = tokio::net::UnixListener::bind(&socket_path)
            .with_context(|| format!("bind Unix stream socket {}", socket_path.display()))?;
        info!(path = %socket_path.display(), "mesh-uart listening (SOCK_STREAM)");
        serve_stream_listener(listener, service).await
    }
}
