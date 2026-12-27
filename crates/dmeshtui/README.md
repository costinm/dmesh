# dmeshtui

Install the DMesh and ssh-mesh packages with their schemas. Start locally:

```sh
dmeshtui --app mesh-init
dmeshtui --app lmesh
```

Enter `net.status` for lmesh. Ctrl-P searches installed methods, Tab cycles
services, F2 opens [Wi-Fi controls](../../docs/debugging.md#wi-fi-controls),
and Ctrl-Q exits. Installed schemas do not establish service availability.

Use `--endpoint /path/to/mesh.sock.fval` or `DMESHTUI_MESH_SOCK` to fix
the local service socket. All sockets must accept FVal4 over `SOCK_SEQPACKET`.

F3 (`/hosts`) reads local peer configuration and discovery files. Select a
device with ↑↓ and Enter, or use `/connect NAME` (`--remote NAME` at startup).
The gateway resolves the device on the first request. `/local` clears the
destination. `--gateway /path/to/socket.fval` overrides the local gateway.

The Android frontend shares the library model with terminal features disabled.
