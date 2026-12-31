use anyhow::Context;
use mesh_tun::control::{
    BwrapInfoServerConfig, EgressRedirectConfig, run_bwrap_info_server, run_control_server,
};
use mesh_tun::flow::MeshPassthrough;
use mesh_tun::policy::AllowAllPolicy;
use mesh_tun::uds::{UdsServerConfig, UdsStyle, run_uds_server};
use mesh_tun::vhost_user::{VhostUserNetConfig, spawn_vhost_user_net};
use mesh_tun::{MeshTun, MeshTunConfig};
use serde::Deserialize;
use std::env;
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::os::unix::io::FromRawFd;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use tokio::net::UnixListener;

/// Runtime configuration file matching `mesh.tun.MeshTunConfig` (`proto/mesh-tun.proto`).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeshTunConfigFile {
    mode: Option<String>,
    run_dir: Option<String>,
    name: Option<String>,
    address: Option<String>,
    prefix_len: Option<u8>,
    mtu: Option<usize>,
    packet_queue_capacity: Option<usize>,
    vm_id: Option<String>,
    socket: Option<String>,
    uds_style: Option<String>,
    control_socket: Option<String>,
    bwrap_socket: Option<String>,
    vhost_socket: Option<String>,
    enable_vhost: Option<bool>,
    bwrap_pool: Option<String>,
    bwrap_if: Option<String>,
    bwrap_first_host: Option<u32>,
    bwrap_gw: Option<String>,
    bwrap_vm_id: Option<String>,
    egress_redirect_port: Option<u16>,
    egress_proxy_uid: Option<i32>,
    tcp_max_flows: Option<usize>,
    tcp_per_flow_queue: Option<usize>,
    tcp_handshake_timeout_ms: Option<u64>,
    tcp_connect_timeout_ms: Option<u64>,
}

#[derive(Debug, Clone)]
struct ResolvedMeshTunSettings {
    mode: String,
    run_dir: PathBuf,
    tun: MeshTunConfig,
    socket: String,
    uds_style: UdsStyle,
    control_socket: String,
    bwrap_socket: String,
    vhost_socket: Option<PathBuf>,
    bwrap: BwrapInfoServerConfig,
}

fn load_config_file_from(
    path: Option<&Path>,
    explicit: bool,
) -> Result<MeshTunConfigFile, anyhow::Error> {
    let Some(path) = path else {
        return Ok(MeshTunConfigFile::default());
    };
    if !path.is_file() {
        if explicit {
            anyhow::bail!("MESH_TUN_CONFIG file not found: {}", path.display());
        }
        return Ok(MeshTunConfigFile::default());
    }
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("read mesh-tun config {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("parse mesh-tun config {}", path.display()))
}

fn load_config_file() -> Result<MeshTunConfigFile, anyhow::Error> {
    if let Some(raw) = env::var_os("MESH_TUN_CONFIG") {
        let trimmed = raw.to_string_lossy().trim().to_owned();
        if !trimmed.is_empty() {
            return load_config_file_from(Some(Path::new(&trimmed)), true);
        }
    }
    let default_path = env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|home| PathBuf::from(home).join("etc").join("mesh-tun.toml"));
    load_config_file_from(default_path.as_deref(), false)
}

fn resolve_mesh_tun_settings_with<F>(
    file: &MeshTunConfigFile,
    get_env: F,
) -> Result<ResolvedMeshTunSettings, anyhow::Error>
where
    F: Fn(&str) -> Option<String>,
{
    let env_non_empty = |key: &str| {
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

    let mode = env_non_empty("MESH_TUN_MODE")
        .or_else(|| file_non_empty(&file.mode))
        .unwrap_or_else(|| "uds".to_string());

    let run_dir = env_non_empty("MESH_TUN_RUN")
        .or_else(|| file_non_empty(&file.run_dir))
        .map(PathBuf::from)
        .unwrap_or_else(|| mesh::paths::AppPaths::for_app("mesh-tun").run);

    let mut tun = MeshTunConfig::default();
    if let Some(name) = env_non_empty("MESH_TUN_NAME").or_else(|| file_non_empty(&file.name)) {
        tun.name = Some(name);
    }
    if let Some(address) =
        env_non_empty("MESH_TUN_ADDRESS").or_else(|| file_non_empty(&file.address))
    {
        tun.address = address.parse()?;
    }
    if let Some(prefix_len) = env_non_empty("MESH_TUN_PREFIX_LEN") {
        tun.prefix_len = prefix_len.parse()?;
    } else if let Some(prefix_len) = file.prefix_len {
        tun.prefix_len = prefix_len;
    }
    if let Some(mtu) = env_non_empty("MESH_TUN_MTU") {
        tun.mtu = mtu.parse()?;
    } else if let Some(mtu) = file.mtu {
        tun.mtu = mtu;
    }
    if let Some(capacity) = env_non_empty("MESH_TUN_PACKET_QUEUE") {
        tun.packet_queue_capacity = capacity.parse()?;
    } else if let Some(capacity) = file.packet_queue_capacity {
        tun.packet_queue_capacity = capacity;
    }
    if let Some(vm_id) = env_non_empty("MESH_TUN_VM_ID").or_else(|| file_non_empty(&file.vm_id)) {
        tun.vm_id = vm_id;
    }
    if let Some(max_flows) = env_non_empty("MESH_TUN_TCP_MAX_FLOWS") {
        tun.tcp_proxy_config.max_flows = max_flows.parse()?;
    } else if let Some(max_flows) = file.tcp_max_flows {
        tun.tcp_proxy_config.max_flows = max_flows;
    }
    if let Some(capacity) = env_non_empty("MESH_TUN_TCP_PER_FLOW_QUEUE") {
        tun.tcp_proxy_config.per_flow_queue_capacity = capacity.parse()?;
    } else if let Some(capacity) = file.tcp_per_flow_queue {
        tun.tcp_proxy_config.per_flow_queue_capacity = capacity;
    }
    if let Some(timeout_ms) = env_non_empty("MESH_TUN_TCP_HANDSHAKE_TIMEOUT_MS") {
        tun.tcp_proxy_config.handshake_timeout =
            std::time::Duration::from_millis(timeout_ms.parse()?);
    } else if let Some(timeout_ms) = file.tcp_handshake_timeout_ms {
        tun.tcp_proxy_config.handshake_timeout = std::time::Duration::from_millis(timeout_ms);
    }
    if let Some(timeout_ms) = env_non_empty("MESH_TUN_TCP_CONNECT_TIMEOUT_MS") {
        tun.tcp_proxy_config.connect_timeout =
            std::time::Duration::from_millis(timeout_ms.parse()?);
    } else if let Some(timeout_ms) = file.tcp_connect_timeout_ms {
        tun.tcp_proxy_config.connect_timeout = std::time::Duration::from_millis(timeout_ms);
    }

    let socket = env_non_empty("MESH_TUN_SOCKET")
        .or_else(|| file_non_empty(&file.socket))
        .unwrap_or_else(|| "qemu.sock".to_string());
    let uds_style_str = env_non_empty("MESH_TUN_UDS_STYLE")
        .or_else(|| file_non_empty(&file.uds_style))
        .unwrap_or_else(|| "qemu".to_string());
    let uds_style = UdsStyle::from_env_value(&uds_style_str)?;
    let control_socket = env_non_empty("MESH_TUN_CONTROL_SOCKET")
        .or_else(|| file_non_empty(&file.control_socket))
        .unwrap_or_else(|| "control.sock".to_string());
    let bwrap_socket = env_non_empty("MESH_TUN_BWRAP_SOCKET")
        .or_else(|| file_non_empty(&file.bwrap_socket))
        .unwrap_or_else(|| "bwrap.sock".to_string());

    let enable_vhost = env_non_empty("MESH_TUN_ENABLE_VHOST")
        .map(|v| env_value_truthy(&v))
        .or(file.enable_vhost)
        .unwrap_or(false);
    let vhost_socket = env_non_empty("MESH_TUN_VHOST_SOCKET")
        .or_else(|| file_non_empty(&file.vhost_socket))
        .map(PathBuf::from)
        .or_else(|| enable_vhost.then(|| run_dir.join("vhost.sock")));

    let pool = env_non_empty("MESH_TUN_BWRAP_POOL")
        .or_else(|| file_non_empty(&file.bwrap_pool))
        .unwrap_or_else(|| "10.5.0.0/24".to_string());
    let (network, prefix_len) = parse_ipv4_cidr(&pool)?;
    let first_host = match env_non_empty("MESH_TUN_BWRAP_FIRST_HOST") {
        Some(value) => value.parse()?,
        None => file.bwrap_first_host.unwrap_or(2),
    };
    let egress_port = match env_non_empty("MESH_TUN_EGRESS_REDIRECT_PORT") {
        Some(value) => value.parse::<u16>()?,
        None => file.egress_redirect_port.unwrap_or(0),
    };
    let egress_redirect = if egress_port == 0 {
        None
    } else {
        let proxy_uid = match env_non_empty("MESH_TUN_EGRESS_PROXY_UID") {
            Some(value) => Some(value.parse::<u32>()?),
            None => match file.egress_proxy_uid {
                Some(uid) if uid >= 0 => Some(uid as u32),
                _ => None,
            },
        };
        Some(EgressRedirectConfig {
            listen_port: egress_port,
            proxy_uid,
        })
    };
    let bwrap = BwrapInfoServerConfig {
        if_name: env_non_empty("MESH_TUN_BWRAP_IF")
            .or_else(|| file_non_empty(&file.bwrap_if))
            .unwrap_or_else(|| "tap0".to_string()),
        network,
        prefix_len,
        first_host,
        gateway: env_non_empty("MESH_TUN_BWRAP_GW")
            .or_else(|| file_non_empty(&file.bwrap_gw))
            .unwrap_or_else(|| Ipv4Addr::from(u32::from(network).saturating_add(1)).to_string()),
        vm_id: env_non_empty("MESH_TUN_BWRAP_VM_ID")
            .or_else(|| file_non_empty(&file.bwrap_vm_id))
            .unwrap_or_else(|| "bwrap".to_string()),
        egress_redirect,
    };

    Ok(ResolvedMeshTunSettings {
        mode,
        run_dir,
        tun,
        socket,
        uds_style,
        control_socket,
        bwrap_socket,
        vhost_socket,
        bwrap,
    })
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<(), anyhow::Error> {
    let args: Vec<String> = env::args().collect();
    if args.len() > 1 && args[1] == "bwrap" {
        return run_bwrap_command(&args[2..]);
    }

    let (log_buffer, _trace_guard) = mesh::local_trace::init("mesh-tun");
    let file_cfg = load_config_file()?;
    let settings = resolve_mesh_tun_settings_with(&file_cfg, |k| env::var(k).ok())?;

    // Bind the UDS trace socket (with optional FD activation via
    // MESH_TUN_TRACE_FD). The path comes from `default_trace_socket_path`,
    // which is governed by `MESH_RUN_DIR` / `HOME` — if neither is set, the
    // trace surface is off and we skip the bind entirely.
    if let Some(trace_socket) = mesh::local_trace::default_trace_socket_path("mesh-tun") {
        let trace_socket_str = trace_socket.to_string_lossy().to_string();
        match resolve_and_bind_uds(
            &settings.run_dir,
            &trace_socket_str,
            "MESH_TUN_TRACE_FD",
            None,
        ) {
            Ok(trace_listener) => {
                tokio::spawn(async move {
                    if let Err(error) = mesh::local_trace::start_uds_listener_from_listener(
                        trace_listener,
                        log_buffer,
                    )
                    .await
                    {
                        tracing::error!(%error, "UDS trace listener stopped");
                    }
                });
            }
            Err(error) => {
                tracing::error!(%error, "Failed to bind UDS trace listener");
            }
        }
    } else {
        tracing::debug!("trace socket directory unavailable; not binding UDS trace listener");
    }

    let passthrough = Arc::new(MeshPassthrough::new(settings.tun.vm_id.clone()));

    match settings.mode.as_str() {
        "tun" | "real-tun" => run_real_tun(settings.tun, passthrough).await,
        "uds" | "unix" | "unix-socket" => run_capture_sockets(settings, passthrough).await,
        other => anyhow::bail!("unsupported MESH_TUN_MODE={other}; expected uds or tun"),
    }
}

fn run_bwrap_command(args: &[String]) -> Result<(), anyhow::Error> {
    let Some(command_separator) = args.iter().position(|arg| arg == "--") else {
        anyhow::bail!("usage: mesh-tun bwrap [bwrap-args...] -- [command...]");
    };

    let file_cfg = load_config_file().unwrap_or_default();
    let run_dir = env::var("MESH_TUN_RUN")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .or_else(|| {
            file_cfg
                .run_dir
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(ToOwned::to_owned)
        })
        .map(PathBuf::from)
        .unwrap_or_else(|| mesh::paths::AppPaths::for_app("mesh-tun").run);
    let bwrap_socket_raw = env::var("MESH_TUN_BWRAP_SOCKET")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .or_else(|| {
            file_cfg
                .bwrap_socket
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| "bwrap.sock".into());
    let bwrap_socket = if bwrap_socket_raw.starts_with('/') || bwrap_socket_raw.starts_with('_') {
        bwrap_socket_raw
    } else {
        run_dir.join(&bwrap_socket_raw).to_string_lossy().into_owned()
    };
    let stream = std::os::unix::net::UnixStream::connect(&bwrap_socket)
        .map_err(|error| anyhow::anyhow!("connect {bwrap_socket}: {error}"))?;
    let info_fd = dup_fd(stream.as_raw_fd())?;
    let block_fd = dup_fd(stream.as_raw_fd())?;
    drop(stream);

    let mut bwrap_args = args[..command_separator].to_vec();
    let command = if command_separator + 1 == args.len() {
        vec![env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string())]
    } else {
        args[command_separator + 1..].to_vec()
    };

    bwrap_args.extend([
        "--info-fd".to_string(),
        info_fd.to_string(),
        "--block-fd".to_string(),
        block_fd.to_string(),
        "--".to_string(),
    ]);
    bwrap_args.extend(command);

    let status = Command::new("bwrap").args(&bwrap_args).status();
    close_fd(info_fd);
    close_fd(block_fd);

    let status = status?;
    if let Some(code) = status.code() {
        std::process::exit(code);
    }
    if let Some(signal) = status.signal() {
        anyhow::bail!("bwrap terminated by signal {signal}");
    }
    anyhow::bail!("bwrap terminated without an exit code")
}

/// Duplicate a file descriptor for passing to `bwrap`.
///
/// The returned fd must be inheritable by the immediate `bwrap` process because
/// it is passed as `--info-fd` or `--block-fd`. `bwrap` owns closing or
/// forwarding those descriptors according to its own sandbox setup.
fn dup_fd(fd: i32) -> Result<i32, anyhow::Error> {
    // SAFETY: `fd` is a valid open file descriptor owned by the caller.
    let duplicated = unsafe { libc::fcntl(fd, libc::F_DUPFD, 3) };
    if duplicated < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(duplicated)
}

fn close_fd(fd: i32) {
    // SAFETY: fd is a valid open file descriptor owned by the caller.
    unsafe {
        libc::close(fd);
    }
}

/// Set `FD_CLOEXEC` on an existing file descriptor.
///
/// Best-effort: logs a warning on failure. This prevents the FD from being
/// inherited by child processes spawned via `execve()` (e.g. bwrap workloads).
fn set_fd_cloexec(fd: i32) {
    // SAFETY: fd is a valid open file descriptor. F_GETFD/F_SETFD do not
    // have undefined behavior on valid fds.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        tracing::warn!("fcntl(F_GETFD) failed on fd {}", fd);
        return;
    }
    if flags & libc::FD_CLOEXEC != 0 {
        return; // already set
    }
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
    if rc < 0 {
        tracing::warn!("fcntl(F_SETFD FD_CLOEXEC) failed on fd {}", fd);
    }
}

async fn run_real_tun(
    config: MeshTunConfig,
    passthrough: Arc<MeshPassthrough>,
) -> Result<(), anyhow::Error> {
    let tun = MeshTun::new(config)?;
    let injector = tun
        .run_with_policy(
            Arc::new(AllowAllPolicy),
            passthrough.clone(),
            passthrough.clone(),
        )
        .await?;
    passthrough.set_injector(injector);
    std::future::pending::<()>().await;
    Ok(())
}

async fn run_capture_sockets(
    settings: ResolvedMeshTunSettings,
    passthrough: Arc<MeshPassthrough>,
) -> Result<(), anyhow::Error> {
    let run_dir = settings.run_dir;
    let socket_path_str = settings.socket;

    let resolved_socket_path = if socket_path_str.starts_with('/') {
        PathBuf::from(&socket_path_str)
    } else if socket_path_str.starts_with('_') {
        PathBuf::from(&socket_path_str)
    } else {
        run_dir.join(&socket_path_str)
    };

    let capture_listener = resolve_and_bind_uds(
        &run_dir,
        &socket_path_str,
        "MESH_TUN_CAPTURE_FD",
        Some("LISTEN_FD"),
    )?;

    let control_listener = resolve_and_bind_uds(
        &run_dir,
        &settings.control_socket,
        "MESH_TUN_CONTROL_FD",
        None,
    )?;
    let bwrap_listener = resolve_and_bind_uds(
        &run_dir,
        &settings.bwrap_socket,
        "MESH_TUN_BWRAP_FD",
        None,
    )?;

    let mtu = settings.tun.mtu;
    let packet_queue_capacity = settings.tun.packet_queue_capacity;
    let tun = MeshTun::new(settings.tun)?;
    let (injector, tun_tx, mut stack_rx) = tun
        .run_with_channels_and_policy(
            Arc::new(AllowAllPolicy),
            passthrough.clone(),
            passthrough.clone(),
        )
        .await?;
    passthrough.set_injector(injector);

    let (fallback_tx, fallback_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(packet_queue_capacity);
    tokio::spawn(async move {
        while let Some(packet) = stack_rx.recv().await {
            if !mesh_tun::control::route_outgoing_packet(&packet) {
                if fallback_tx.try_send(packet).is_err() {
                    mesh_tun::stats::stats()
                        .fallback_queue_full
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
    });

    let control_tx = tun_tx.clone();
    tokio::spawn(async move {
        if let Err(error) = run_control_server(control_listener, control_tx).await {
            tracing::error!(%error, "mesh-tun control socket stopped");
        }
    });

    let bwrap_tx = tun_tx.clone();
    let bwrap_config = settings.bwrap;
    tokio::spawn(async move {
        if let Err(error) = run_bwrap_info_server(bwrap_listener, bwrap_config, bwrap_tx).await {
            tracing::error!(%error, "mesh-tun bwrap info socket stopped");
        }
    });

    if let Some(socket_path) = settings.vhost_socket {
        let mut vhost_config =
            VhostUserNetConfig::new(socket_path, passthrough.vm_id().to_string());
        vhost_config.mtu = mtu;
        spawn_vhost_user_net(vhost_config)?;
    }

    run_uds_server(
        capture_listener,
        UdsServerConfig::new(resolved_socket_path, settings.uds_style),
        tun_tx,
        fallback_rx,
    )
    .await
}

fn parse_ipv4_cidr(value: &str) -> Result<(Ipv4Addr, u8), anyhow::Error> {
    let Some((addr, prefix_len)) = value.split_once('/') else {
        anyhow::bail!("expected IPv4 CIDR, got {value}");
    };
    let prefix_len = prefix_len.parse::<u8>()?;
    if prefix_len > 32 {
        anyhow::bail!("invalid IPv4 prefix length {prefix_len}");
    }
    Ok((addr.parse()?, prefix_len))
}

fn env_value_truthy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn resolve_and_bind_uds(
    run_dir: &Path,
    path_str: &str,
    specific_fd_var: &str,
    fallback_fd_var: Option<&str>,
) -> Result<UnixListener, anyhow::Error> {
    let fd_str = env::var(specific_fd_var)
        .ok()
        .or_else(|| fallback_fd_var.and_then(|var| env::var(var).ok()));

    if let Some(fd_str) = fd_str {
        if let Ok(fd) = fd_str.parse::<i32>() {
            tracing::info!("Using activated listener FD {} for {}", fd, path_str);
            // SAFETY: the FD was passed by the parent (systemd-style
            // activation) and is a valid, owned UnixListener fd.
            let std_listener = unsafe { std::os::unix::net::UnixListener::from_raw_fd(fd) };
            std_listener.set_nonblocking(true)?;
            // Ensure the listener is closed on exec so it does not leak into
            // spawned bwrap workloads or other child processes.
            use std::os::fd::AsRawFd;
            set_fd_cloexec(std_listener.as_raw_fd());
            let listener = UnixListener::from_std(std_listener)?;
            return Ok(listener);
        }
    }

    let actual_path = if path_str.starts_with('_') {
        path_str.replacen('_', "\0", 1)
    } else if path_str.starts_with('/') {
        path_str.to_string()
    } else {
        let _ = std::fs::create_dir_all(run_dir);
        run_dir.join(path_str).to_string_lossy().into_owned()
    };

    if !actual_path.starts_with('\0') {
        let path = std::path::Path::new(&actual_path);
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
    }
    let listener = UnixListener::bind(&actual_path)?;
    tracing::info!("Listening on UDS {:?}", actual_path);

    if !actual_path.starts_with('\0') {
        // Set permissions to 0660
        let mut perms = std::fs::metadata(&actual_path)?.permissions();
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o660);
        std::fs::set_permissions(&actual_path, perms)?;
    }

    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    #[test]
    fn duplicated_bwrap_fd_is_inheritable() {
        let mut fds = [0i32; 2];
        let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
        assert_eq!(rc, 0);
        let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

        let dup = dup_fd(read_fd.as_raw_fd()).expect("duplicate fd");
        assert!(dup >= 3);
        let flags = unsafe { libc::fcntl(dup, libc::F_GETFD) };
        assert!(flags >= 0);
        assert_eq!(flags & libc::FD_CLOEXEC, 0);

        close_fd(dup);
        drop(read_fd);
        drop(write_fd);
    }

    #[test]
    fn toml_config_covers_proto_fields_and_rejects_unknown() {
        let parsed: MeshTunConfigFile = toml::from_str(
            r#"
            mode = "tun"
            run_dir = "/run/mesh/mesh-tun"
            name = "mesh0"
            address = "10.6.0.1"
            prefix_len = 24
            mtu = 1400
            packet_queue_capacity = 2048
            vm_id = "vm-a"
            socket = "cap.sock"
            uds_style = "qemu"
            control_socket = "ctl.sock"
            bwrap_socket = "bw.sock"
            enable_vhost = true
            bwrap_pool = "10.6.0.0/24"
            bwrap_if = "tap1"
            bwrap_first_host = 10
            bwrap_gw = "10.6.0.1"
            bwrap_vm_id = "sandbox"
            egress_redirect_port = 15001
            egress_proxy_uid = 1006
            tcp_max_flows = 1024
            tcp_per_flow_queue = 64
            tcp_handshake_timeout_ms = 5000
            tcp_connect_timeout_ms = 4000
            "#,
        )
        .expect("parse MeshTunConfigFile");

        let resolved = resolve_mesh_tun_settings_with(&parsed, |_| None).expect("resolve");
        assert_eq!(resolved.mode, "tun");
        assert_eq!(resolved.run_dir, PathBuf::from("/run/mesh/mesh-tun"));
        assert_eq!(resolved.tun.name.as_deref(), Some("mesh0"));
        assert_eq!(resolved.tun.address.to_string(), "10.6.0.1");
        assert_eq!(resolved.tun.prefix_len, 24);
        assert_eq!(resolved.tun.mtu, 1400);
        assert_eq!(resolved.tun.packet_queue_capacity, 2048);
        assert_eq!(resolved.tun.vm_id, "vm-a");
        assert_eq!(
            resolved.vhost_socket,
            Some(PathBuf::from("/run/mesh/mesh-tun/vhost.sock"))
        );
        assert_eq!(resolved.bwrap.first_host, 10);
        assert_eq!(
            resolved.bwrap.egress_redirect,
            Some(EgressRedirectConfig {
                listen_port: 15001,
                proxy_uid: Some(1006),
            })
        );
        assert_eq!(resolved.tun.tcp_proxy_config.max_flows, 1024);

        assert!(
            toml::from_str::<MeshTunConfigFile>("legacy_real_tun = true").is_err(),
            "unknown field must be rejected"
        );
    }

    #[test]
    fn env_overrides_config_file_over_defaults() {
        let file = MeshTunConfigFile {
            mode: Some("tun".into()),
            mtu: Some(1400),
            vm_id: Some("from-file".into()),
            egress_redirect_port: Some(15001),
            egress_proxy_uid: Some(-1),
            ..Default::default()
        };
        let resolved = resolve_mesh_tun_settings_with(&file, |k| match k {
            "MESH_TUN_MODE" => Some("uds".into()),
            "MESH_TUN_MTU" => Some("1280".into()),
            "MESH_TUN_BWRAP_POOL" => Some("10.9.0.0/24".into()),
            _ => None,
        })
        .expect("resolve");
        assert_eq!(resolved.mode, "uds");
        assert_eq!(resolved.tun.mtu, 1280);
        assert_eq!(resolved.tun.vm_id, "from-file");
        assert_eq!(resolved.bwrap.gateway, "10.9.0.1");
        assert_eq!(
            resolved.bwrap.egress_redirect,
            Some(EgressRedirectConfig {
                listen_port: 15001,
                proxy_uid: None,
            })
        );
    }
}
