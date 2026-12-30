# dmeshtui

Install the DMesh and ssh-mesh packages with their schemas. Start locally:

```sh
dmeshtui --app mesh-init
dmeshtui --app lmesh
```

Press **Ctrl-X** (or **Alt-X**), release, then press a key below. For example,
**Ctrl-X s** scans. **Esc** cancels. **Tab**, **← →**, **Enter** also work.
The menu is available from the prompt and the latest result.

| After Ctrl-X | Action |
|---|---|
| r / h | Check Wi-Fi status / choose a host |
| n | Mesh status for the selected host |
| w | Browse telemetry and subscriptions |
| i / m | Local notification inbox / chat · q returns |
| s / c | Request a new scan / show cached networks |
| b | Compare access points without switching |
| l / p | Return to local / browse commands |
| ? | Help |

Use ↑↓ on the latest scan, Enter to review the selected access point, then
`y` to connect using the saved profile. This can interrupt SSH. `a` toggles
link details. PgUp/PgDn scroll earlier output; End returns to the latest.
Previous results are read-only. `/` starts a command from any panel.

In `/mesh`, use ↑↓ to scroll and `r` to refresh the snapshot. For a fresh
AP list, run **Ctrl-X s** then **Ctrl-X n**. ESP probe capabilities show
which links a device advertises. Relay availability remains unverified.

- `/commands net` searches methods. Enter inserts one for editing.
- `/service` lists installed services. `/service lmesh` selects one.
- `/wifi` shows status. `/wifi cached`, `/wifi scan`, `/wifi best` and
  `/wifi advanced` open [Wi-Fi controls](../../docs/debugging.md#wi-fi-controls).
- Ctrl-N cycles services. Ctrl-P opens the command picker. Ctrl-Q quits.

Use `--endpoint /path/to/mesh.sock.fval` or `DMESHTUI_MESH_SOCK` to fix
the local service socket. All sockets must accept FVal4 over `SOCK_SEQPACKET`.

`/hosts` reads local peer configuration and discovery files. Select a
device with ↑↓ and Enter, or use `/connect NAME` (`--remote NAME` at startup).
The gateway resolves the device on the first request. `/local` clears the
destination. `--gateway /path/to/socket.fval` overrides the local gateway.

The Android frontend shares the library model with terminal features disabled.

## Watch

Press **Ctrl-X w**. Choose with ↑↓ or press `f` to search. Enter toggles a
**Watch** or runs a **Get** once. The installed schema can include methods
unavailable on a host.

Use → for the feed, ← for sources, PgUp/PgDn to scroll, End to follow,
Esc to hide, `x` to stop all. `/` starts a command:

```text
/watch get telemetry.nan
/watch list
/watch stop 1
/watch stop all
/watch clear
```

Each watch uses the service selected at creation. Changing hosts clears watches
and the 200-entry feed. Up to eight watches run per session. The feed stays
out of `/save`. Watch uses push delivery only. Get reads once. The displayed
`mesh` command runs the same RPC. `trace.subscribe` only acknowledges capability.
