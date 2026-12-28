# dmeshtui

Install the DMesh and ssh-mesh packages with their schemas. Start locally:

```sh
dmeshtui --app mesh-init
dmeshtui --app lmesh
```

Type `/` and press Enter for help. In a panel, `/` starts a new command.

- `/commands net` searches methods. Enter inserts one for editing.
- `/service` lists installed services. `/service lmesh` selects one.
- `/wifi` shows status. `/wifi cached`, `/wifi scan`, `/wifi best` and
  `/wifi advanced` open [Wi-Fi controls](../../docs/debugging.md#wi-fi-controls).
- `/quit` exits. F2, F3 and Ctrl-P remain optional shortcuts.

Use `--endpoint /path/to/mesh.sock.fval` or `DMESHTUI_MESH_SOCK` to fix
the local service socket. All sockets must accept FVal4 over `SOCK_SEQPACKET`.

`/hosts` reads local peer configuration and discovery files. Select a
device with ↑↓ and Enter, or use `/connect NAME` (`--remote NAME` at startup).
The gateway resolves the device on the first request. `/local` clears the
destination. `--gateway /path/to/socket.fval` overrides the local gateway.

The Android frontend shares the library model with terminal features disabled.
