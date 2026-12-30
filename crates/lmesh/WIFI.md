# lmesh Wi-Fi API

`lmesh` is the Linux mesh daemon and owns the selected Wi-Fi interface, raw-NAN
monitor, BLE adapter and local control socket. It does not serve HTTP itself.
Its radio implementation currently lives in the internal `lmesh-wifi` library;
the public Wi-Fi request reference is [`proto/`](../../proto/); adapter details
are in [the radio README](../lmesh-wifi/README.md).

## Endpoints

- **Control: Unix domain socket** `/run/mesh/lmesh/mesh.sock.fval`. Local
  interaction (the `mesh lmesh <method>` client, `dmesh-cli`, tests) uses this
  socket. It is mode 0666 and enforces `SO_PEERCRED` + `auth.toml` (`LMESH_AUTH_FILE`
  or `$HOME/etc/auth.toml`).
- **Multiplexed streams: Unix domain socket** `/run/mesh/lmesh/mesh.mux.sock`
  (`LMESH_MUX_UDS`). Serves `quic-mux` handler streams from the same registry
  with `SO_PEERCRED` + `auth.toml` authorization.
- **UDP 3339**: the DMesh QUIC-lite port shared with ESP32 and Android (assigned
  caller `anon` until `quic-link` peer auth is in place; mutating methods require
  an authenticated caller).
- **HTTP: not served by lmesh.** HTTP, auth and certificates belong to
  ssh-mesh. The intended design is an ssh-mesh HTTP forwarder configured to
  forward to the lmesh UDS; it is not configured yet (planned, low priority,
  see `notes/ai/2026-11-08-lmesh-wifi-validation-gaps.md`). The former 18981
  port is not listened on. On Android the HTTP and SSH servers run in-process
  in dmesh-android.

## Wi-Fi model

`transport.set` carries a declarative intent: which transports should be
enabled. There are no wifi-specific scan, P2P or arbitrary-AP methods.

- AP is on or off. The AP uses the well-known mesh SSID and PSK and is started
  through `wpa_supplicant` (Android clients require WPA). A request cannot
  choose a name or configuration.
- Station mode may name a desired SSID. The PSK is not a request field: it is
  the well-known mesh PSK or comes from a credentials file.
- Scan results and peers (Wi-Fi, BLE, serial, NAN) are meant to appear through
  the common, transport-independent `discovery.*` methods.

The packaged [lmesh.toml](mesh-init/lmesh.toml) selects the interface from
`/home/net/net.toml` or detects it at startup. For host-specific settings,
install the unit in `/home/admin/etc/mesh-init/lmesh.toml`. Add
`SupplementaryGroups = ["plugdev", "dialout"]` under `[Service]` only where
required for BLE and USB serial companions.

## Host networking (`/home/net`, UID `1006`)

`lmesh` can run as the dedicated `net` user (`UID 1006`, `GID 1006`) under
`/home/net` with `AmbientCapabilities = ["CAP_NET_ADMIN", "CAP_NET_RAW"]` and
`CapabilityBoundingSet = ["CAP_SETPCAP", "CAP_NET_ADMIN", "CAP_NET_RAW"]`:

- **Configuration sources (no rootfs `/etc` dependencies)**: `LMESH_NET_CONFIG` /
  `LMESH_INFRA_STA_FILE`, `$HOME/net.toml`, `$HOME/infra-sta.toml`,
  `$HOME/etc/infra-sta.toml`, `/home/admin/etc/lmesh/infra-sta.toml`, and
  `/z/c/initos/etc/lmesh/infra-sta.toml`, plus fallback STA profile import from
  `LMESH_WPA_CONF`, `$HOME/wpa_supplicant-<iface>.conf`, `$HOME/wpa_supplicant.conf`,
  `$HOME/wpa-supplicant.conf`, `/z/c/initos/etc/wpa_supplicant/wpa_supplicant-<iface>.conf`,
  or `/z/c/initos/etc/wpa_supplicant/wpa_supplicant.conf` (`mode=0` STA blocks only).
  WPA2 accepts passphrases or 64-hex raw PSKs. WPA3-SAE requires a passphrase.
- **Non-blocking startup & hotplug events**: `lmesh` never blocks boot waiting
  for a wireless interface. If the target interface is absent at startup, it
  enters `waiting` state, listens asynchronously on `NETLINK_ROUTE`
  (`RTNLGRP_LINK`) and wakes on changes to the owned interface index.
  No `mesh-init` link handler is needed. `transport.set` overrides automatic
  selection until `net.reconcile clear_override=true`.
- **STA selection and quasi-open AP fallback**: Once the interface is present,
  `lmesh` scans visible BSSIDs and picks the highest-priority visible SSID. If no
  configured SSID is visible (or association fails), it falls back to the DMesh
  quasi-open AP (`DIRECT-dmesh` with WPA2 passphrase `dmesh-p2p`, falling back to
  `NanOpenAp` if unsupported) plus NAN/ESP-NOW on channel 6, and re-scans every
  `sta_retry_interval_secs` (default `180s`) to return when a configured SSID
  reappears.
- **Periodic BSSID roaming**: While unpinned in STA mode, `lmesh` monitors
  signal strength and runs full `nl80211` scans (waiting for
  `NL80211_CMD_NEW_SCAN_RESULTS`) when RSSI is unknown or at/below
  `roam_rssi_threshold_dbm` (default `-72 dBm`, rechecked every `15s` capped by
  `roam_interval_secs`). Automatic roaming requires sufficient gain
  (`roam_hysteresis_dbm`, default `8 dB`) and an expired cooldown; healthy
  links skip disruptive off-channel scans until `net.bssid_check` is invoked.
- **Power save, stable IPv6 LL, IPv6 RS, static/auto IPv4, DNS, optional DHCP**:
  `power_save` is explicitly disabled via `nl80211` (`power_save = false`
  default) unless `net.power_save` overrides it for the service lifetime. A deterministic
  `fe80::` link-local address (`eui64`, `device_id`, `host_index`, or explicit
  `fe80::...` via rtnetlink `IFA_F_NODAD`) is configured and published for UDP6
  discovery. On STA connect, BSSID roam, global IPv6/default-route loss, and a
  periodic keepalive, `lmesh` sends an ICMPv6 Router Solicitation (`ff02::2`,
  with a backed-off retry while missing) so SLAAC global addresses and the
  default route are refreshed promptly without bouncing the interface. Optional static IPv4/gateway or hostname-matched IPv4
  (`ipv4_auto = true`, deriving `<ipv4_auto_base + N>/<ipv4_prefix>` from
  `host<N>`, default base `192.168.0.0/22`, reading hostname from
  `/proc/sys/kernel/hostname`, `$HOSTNAME`, or `/z/c/initos/etc/hostname`) and
  best-effort one-shot `udhcpc` (`dhcp = true`, using `lmesh` as lease hook)
  are non-fatal and never block IPv6 LL or
  discovery. DNS defaults to `1.1.1.1` and `8.8.8.8` (overridable via
  `LMESH_DNS_SERVERS` or `dns = [...]`; `dns = []` disables) and is written to
  `LMESH_RESOLV_CONF` (default `/run/mesh/lmesh/resolv.conf`).
- **`net.*` control RPCs (`proto/net.proto`, component `225`)**: `net.status`,
  `net.bssid_check` (`fresh`, `apply`, `force`, `min_delta_dbm`),
  `net.bssid_switch` (`bssid`, `ssid`, `pin`, `clear_pin`), `net.reconcile`
  (`allow_fallback`, `prefer_ssid`, `clear_override`), `net.power_save`
  (`enabled`), and `net.configure_ip` (`link_local_v6`, `ipv4`, `auto_ipv4`,
  `gateway_v4`, `ipv6`, `gateway_v6`, `dhcp`).

## Interactive `wpa_supplicant` control

`lmesh` spawns `wpa_supplicant` with control directory `/run/mesh/lmesh/wpa` and
a runtime config file `/run/mesh/lmesh/wpa/<iface>.conf` (`update_config=1`).
Any client that speaks the `wpa_ctrl` Unix datagram socket directly (without
D-Bus) can attach concurrently for scanning, troubleshooting, or manual network
setup:

```sh
# Terminal CLI (interactive or one-shot)
wpa_cli -p /run/mesh/lmesh/wpa -i wlan0
wpa_cli -p /run/mesh/lmesh/wpa -i wlan0 status
wpa_cli -p /run/mesh/lmesh/wpa -i wlan0 scan && wpa_cli -p /run/mesh/lmesh/wpa -i wlan0 scan_results

# Inspecting the P2P GO interface when active
wpa_cli -p /run/mesh/lmesh/wpa -i p2p-wlan0-0 status

# Desktop Qt GUIs (direct wpa_ctrl UDS, no D-Bus)
wpa_gui -p /run/mesh/lmesh/wpa -i wlan0
wpa_cute -p /run/mesh/lmesh/wpa -i wlan0
```

Because the config file lives in `/run/mesh/lmesh/wpa` (tmpfs) with
`update_config=1`, `SAVE_CONFIG` from `wpa_cli`/`wpa_gui`/`wpa_cute` works
without writing to persistent storage and survives `lmesh` restarts within the
same boot. `lmesh` shares the same `wpa_supplicant` state machine and can take
back control at any time via `SELECT_NETWORK`, `ROAM`, or `DISCONNECT`.
