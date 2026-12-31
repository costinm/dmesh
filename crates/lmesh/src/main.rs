use anyhow::{Context, Result};
use frpc::link::{LinkName, PeerAddr};
use frpc::pool::{DEFAULT_HEADROOM, DEFAULT_MAX_PAYLOAD};
use quic_base::LazyPool;
use quic_link::{AssocConfig, ConnectionId, LinkId, LinkProfile, TokioAssocDriver};
use quic_mux::{TokioMux, TokioMuxConfig};

mod companion;
mod net;
mod radio;

/// Linux mesh daemon with radio and BLE adapters.
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    if let Some(iface) = std::env::var_os("LMESH_UDHCPC_IFACE") {
        return net::dhcp_event(&iface.to_string_lossy());
    }
    tokio::task::LocalSet::new().run_until(run()).await
}

fn parse_ble_coc_psm(value: &str) -> Result<u16> {
    u16::from_str_radix(value.trim_start_matches("0x"), 16)
        .or_else(|_| value.parse::<u16>())
        .with_context(|| {
            format!(
                "invalid LMESH_BLE_COC_PSM {value:?}: expected a 16-bit unsigned number \
                 (hexadecimal first, e.g. 0x81 or 81, with decimal fallback)"
            )
        })
}

async fn run() -> Result<()> {
    if let Some(cfg) = lmesh_wifi::config::LmeshConfig::load()? {
        cfg.apply_defaults_to_env();
    }
    let defaults = lmesh_wifi::mesh_runtime::LMESH_DEFAULTS;
    let mut mux_acceptors = Vec::new();
    let mut driver_tasks = Vec::new();
    let peer_cid = ConnectionId::new(1).expect("non-zero CID");

    // The raw Wi-Fi bearer (open AP + monitor, NOW and NAN) is `rawnan`'s; it is
    // started from the configured WLAN once the service runs.
    let (mut espnow, radio, observer, wlan_configured) = radio::create::<LazyPool>();
    let now_peer = espnow.target_peer();
    let mut now_driver = TokioAssocDriver::new(AssocConfig::default(), 64);
    let now_profile =
        LinkProfile::radio_short_messages(2, DEFAULT_MAX_PAYLOAD, peer_cid, 8, 2_000, 50_000);
    now_driver
        .add_link_with(
            LinkId(1),
            PeerAddr::new(1).expect("non-zero peer"),
            now_profile,
            |pool, ingress| {
                espnow.attach(pool, ingress);
                Ok::<_, std::convert::Infallible>(espnow)
            },
        )
        .expect("infallible ESP-NOW attach");
    let (now_tx, now_rx, now_task) = now_driver.spawn();
    driver_tasks.push(now_task);
    let (now_mux, now_acceptor) = TokioMux::spawn(true, TokioMuxConfig::default());
    let now_mux_mtu =
        DEFAULT_MAX_PAYLOAD.saturating_sub(quic_link::ShortHeader::MAX_LEN);
    now_mux.add_packet_link(now_tx, now_rx, now_mux_mtu, 10);
    mux_acceptors.push(now_acceptor);

    // A BLE companion connected at startup; `companion.pair kind=ble` attaches
    // more while running.
    if let Ok(address) = std::env::var("LMESH_BLE_COC") {
        let psm = std::env::var("LMESH_BLE_COC_PSM")
            .ok()
            .as_deref()
            .map(parse_ble_coc_psm)
            .transpose()?;
        let mut coc = lmesh_ble_hci::CocBearer::connect(&address, psm)?;
        let mut ble_driver = TokioAssocDriver::new(AssocConfig::default(), 64);
        let ble_profile = LinkProfile::stream_link(1, DEFAULT_MAX_PAYLOAD, 64 * 1024);
        ble_driver
            .add_link_with(
                LinkId(1),
                PeerAddr::new(1).expect("non-zero peer"),
                ble_profile,
                |pool, ingress| {
                    coc.attach(pool, ingress);
                    Ok::<_, std::convert::Infallible>(coc)
                },
            )
            .expect("infallible BLE CoC attach");
        let (tx, rx, task) = ble_driver.spawn();
        driver_tasks.push(task);
        let (mux, acceptor) = TokioMux::spawn(false, TokioMuxConfig::default());
        mux.add_packet_link(tx, rx, DEFAULT_MAX_PAYLOAD, 10);
        mux_acceptors.push(acceptor);
    }
    // A serial port attached at startup; a pairing on that path reuses it.
    if let Some(path) = std::env::var_os("LMESH_UART") {
        let baud = std::env::var("LMESH_UART_BAUD")
            .ok()
            .map(|value| value.parse::<u32>())
            .transpose()?;
        let port = uart_codec::host::UartPort::open(&path, baud)?;
        let mut uart = port.into_tokio(
            LinkName::new("uart")
                .ok_or_else(|| anyhow::anyhow!("invalid UART bearer name"))?,
        )?;
        uart.set_sideband_handler(|received| {
            for line in received.logs {
                tracing::info!(target: "uart", %line);
            }
        });
        let mut uart_driver = TokioAssocDriver::new(AssocConfig::default(), 64);
        let uart_profile =
            LinkProfile::udp_datagram(1, DEFAULT_MAX_PAYLOAD, peer_cid).with_encryption(false);
        uart_driver.add_link_with(
            LinkId(1),
            PeerAddr::new(1).expect("non-zero peer"),
            uart_profile,
            |pool, ingress| {
                uart.attach(pool, DEFAULT_HEADROOM, ingress)?;
                Ok::<_, std::io::Error>(uart)
            },
        )?;
        let (tx, rx, task) = uart_driver.spawn();
        driver_tasks.push(task);
        let (mux, acceptor) = TokioMux::spawn(false, TokioMuxConfig::default());
        mux.add_packet_link(tx, rx, DEFAULT_MAX_PAYLOAD, 10);
        mux_acceptors.push(acceptor);
    }
    let result = lmesh_wifi::mesh_runtime::run_mesh_service(
        defaults,
        Some(now_mux),
        Some(now_peer),
        mux_acceptors,
        Box::new(move |registry, own_key, discovery| {
            companion::register(registry, own_key);
            radio::register(registry, radio, &observer, discovery, wlan_configured);
        }),
    )
    .await;
    for task in driver_tasks {
        task.abort();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::parse_ble_coc_psm;

    #[test]
    fn ble_coc_psm_preserves_hex_precedence_and_decimal_fallback() {
        assert_eq!(parse_ble_coc_psm("0x81").unwrap(), 129);
        assert_eq!(parse_ble_coc_psm("81").unwrap(), 129);
        assert_eq!(parse_ble_coc_psm("65535").unwrap(), u16::MAX);
    }

    #[test]
    fn ble_coc_psm_rejects_bad_values_with_actionable_context() {
        for value in ["invalid", "65536", "0x10000"] {
            let message = parse_ble_coc_psm(value).unwrap_err().to_string();
            assert!(message.contains("LMESH_BLE_COC_PSM"), "{message}");
            assert!(message.contains(value), "{message}");
            assert!(message.contains("16-bit unsigned"), "{message}");
            assert!(message.contains("0x81"), "{message}");
        }
    }
}
