//! Standalone `mesh-uart` service daemon exposing `uart` (211) and CBOR-over-PPP
//! UART forwarding over a Unix socket (`SOCK_SEQPACKET` `.sock.fval` or `SOCK_STREAM`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use mesh::paths::AppPaths;
use mesh::seqpacket::UnixSeqpacketListener;
use mesh::server::take_activated_unix_listener;
use mesh_uart::{UartService, serve_seqpacket_listener, serve_stream_listener};
use serde::Deserialize;
use tracing::info;

#[derive(Debug, Parser)]
#[command(name = "mesh-uart", about = "DMesh host UART management and CBOR/PPP bridge")]
struct Cli {
    /// Unix socket path to listen on (defaults to `/run/mesh/mesh-uart/mesh.sock.fval`).
    #[arg(long)]
    socket: Option<PathBuf>,
    /// Optional default serial device path when non-`uart` component records arrive.
    #[arg(long)]
    port: Option<String>,
    /// Optional physical baud rate for `--port`.
    #[arg(long)]
    baud: Option<u32>,
}

/// Runtime configuration file matching `mesh.uart.MeshUartConfig` (`proto/uart.proto`).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeshUartConfigFile {
    socket: Option<String>,
    port: Option<String>,
    baud: Option<u32>,
    negotiate_baud: Option<bool>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct ResolvedUartConfig {
    socket: Option<PathBuf>,
    port: Option<String>,
    baud: Option<u32>,
    negotiate_baud: bool,
}

fn load_config_file_from(path: Option<&Path>, explicit: bool) -> Result<MeshUartConfigFile> {
    let Some(path) = path else {
        return Ok(MeshUartConfigFile::default());
    };
    if !path.is_file() {
        if explicit {
            anyhow::bail!("MESH_UART_CONFIG file not found: {}", path.display());
        }
        return Ok(MeshUartConfigFile::default());
    }
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("read mesh-uart config {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("parse mesh-uart config {}", path.display()))
}

fn load_config_file() -> Result<MeshUartConfigFile> {
    if let Some(raw) = std::env::var_os("MESH_UART_CONFIG") {
        let trimmed = raw.to_string_lossy().trim().to_owned();
        if !trimmed.is_empty() {
            return load_config_file_from(Some(Path::new(&trimmed)), true);
        }
    }
    let default_path = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|home| PathBuf::from(home).join("etc").join("mesh-uart.toml"));
    load_config_file_from(default_path.as_deref(), false)
}

fn parse_env_bool(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn resolve_config_with<F>(
    cli: &Cli,
    file: &MeshUartConfigFile,
    get_env: F,
) -> Result<ResolvedUartConfig>
where
    F: Fn(&str) -> Option<String>,
{
    let non_empty = |key: &str| {
        get_env(key)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let file_non_empty = |opt: &Option<String>| {
        opt.as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToOwned::to_owned)
    };

    let port = cli
        .port
        .clone()
        .or_else(|| non_empty("MESH_UART_PORT"))
        .or_else(|| file_non_empty(&file.port));
    let baud = match cli.baud {
        Some(b) => Some(b),
        None => match non_empty("MESH_UART_BAUD") {
            Some(raw) => Some(raw.parse::<u32>().context("parse MESH_UART_BAUD")?),
            None => file.baud.filter(|&b| b > 0),
        },
    };
    let socket = cli
        .socket
        .clone()
        .or_else(|| non_empty("MESH_UART_SOCKET").map(PathBuf::from))
        .or_else(|| file_non_empty(&file.socket).map(PathBuf::from));
    let negotiate_baud = non_empty("UART_CODEC_NEGOTIATE_BAUD")
        .map(|v| parse_env_bool(&v))
        .or(file.negotiate_baud)
        .unwrap_or(false);

    Ok(ResolvedUartConfig {
        socket,
        port,
        baud,
        negotiate_baud,
    })
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let file_cfg = load_config_file()?;
    let cfg = resolve_config_with(&cli, &file_cfg, |k| std::env::var(k).ok())?;
    // Propagate file-backed `uart-codec` driver knobs when not already set in env.
    if cfg.negotiate_baud && std::env::var_os("UART_CODEC_NEGOTIATE_BAUD").is_none() {
        // SAFETY: called during single-threaded startup before spawning tasks.
        unsafe { std::env::set_var("UART_CODEC_NEGOTIATE_BAUD", "1") };
    }

    let service = Arc::new(UartService::new(cfg.port, cfg.baud));

    if let Some(listener) = take_activated_unix_listener()
        .map_err(|err| anyhow::anyhow!("adopt activated UART Unix listener: {err}"))?
    {
        info!("mesh-uart serving activated Unix stream listener");
        return serve_stream_listener(listener, service).await;
    }

    let socket_path = match cfg.socket {
        Some(path) => path,
        None => {
            let paths = AppPaths::for_app("mesh-uart");
            PathBuf::from(format!("{}.fval", paths.mesh_socket().display()))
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
        .is_some_and(|name| name.ends_with(".fval"));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_config_matches_proto_and_rejects_unknown_fields() {
        let parsed: MeshUartConfigFile = toml::from_str(
            r#"
            socket = "/tmp/test-uart.sock.fval"
            port = "/dev/ttyUSB0"
            baud = 921600
            negotiate_baud = true
            "#,
        )
        .expect("parse MeshUartConfigFile");
        assert_eq!(parsed.socket.as_deref(), Some("/tmp/test-uart.sock.fval"));
        assert_eq!(parsed.port.as_deref(), Some("/dev/ttyUSB0"));
        assert_eq!(parsed.baud, Some(921600));
        assert_eq!(parsed.negotiate_baud, Some(true));

        let bad = toml::from_str::<MeshUartConfigFile>("unknown_knob = true");
        assert!(bad.is_err(), "unknown config field should be rejected");
    }

    #[test]
    fn precedence_is_cli_over_env_over_file_over_default() {
        let file = MeshUartConfigFile {
            socket: Some("/from/file.sock".into()),
            port: Some("/dev/ttyFile".into()),
            baud: Some(115200),
            negotiate_baud: Some(true),
        };
        let cli = Cli {
            socket: None,
            port: Some("/dev/ttyCli".into()),
            baud: None,
        };
        let resolved = resolve_config_with(&cli, &file, |k| match k {
            "MESH_UART_PORT" => Some("/dev/ttyEnv".into()),
            "MESH_UART_BAUD" => Some("460800".into()),
            "UART_CODEC_NEGOTIATE_BAUD" => Some("0".into()),
            _ => None,
        })
        .expect("resolve");

        assert_eq!(resolved.port.as_deref(), Some("/dev/ttyCli"));
        assert_eq!(resolved.baud, Some(460800));
        assert_eq!(resolved.socket, Some(PathBuf::from("/from/file.sock")));
        assert!(!resolved.negotiate_baud);
    }
}
