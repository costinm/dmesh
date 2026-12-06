# mesh-uart API

Local Linux host UART management and CBOR-over-PPP forwarding service (`mesh-uart`).
Normal stream clients invoke `uart.*` methods locally or pass `--port` / `to=uart:///dev/...`
to forward tagged-CBOR records inside `0x444d_0002` frames on `PORT_QUIC` (`0xf7`).

```sh
mesh mesh-uart uart.list
```

# `uart` API (211)

## 1. `list` — Enumerate available USB/serial ports without opening or claiming them

**Platforms:** L

**Tier:** core

**UI:** default

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|

## 2. `status` — Inspect UART port session state and modem control lines

**Platforms:** L

**Tier:** core

**UI:** default

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `port` | `string` | Serial device path (optional when a managed/default port is active). |
| 2 | `baud` | `u32` | Optional baud hint when probing an unopened port. |

## 3. `open` — Claim and configure an exclusive UART session

**Platforms:** L

**Tier:** core

**UI:** advanced

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `port` | `string` | Serial device path to open exclusively. |
| 2 | `baud` | `u32` | Optional physical baud rate (defaults to 115200). |

## 4. `close` — Release a managed exclusive UART session

**Platforms:** L

**Tier:** core

**UI:** advanced

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `port` | `string` | Managed serial device path to close. |

## 5. `wake` — Send `PORT_WAKE` (`0xf8`) and wait for firmware awake acknowledgement

**Platforms:** L

**Tier:** core

**UI:** default

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `port` | `string` | Serial device path to wake (optional when a default port is set). |
| 2 | `baud` | `u32` | Optional baud rate to restore or negotiate before waking. |

## 6. `baud` — Probe active UART rate and switch volatile physical baud (`0xf9`)

**Platforms:** L

**Tier:** core

**UI:** advanced

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `port` | `string` | Serial device path. |
| 2 | `baud` | `u32` | Target supported UART baud rate. |
| 3 | `from` | `u32` | Optional known current baud rate instead of scanning defaults. |

## 7. `reset` — Pulse the physical reset line (RTS) on a serial device

**Platforms:** L

**Tier:** core

**UI:** advanced

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `port` | `string` | Serial device path to reset. |

## 8. `logs` — Return captured sideband UART diagnostic text

**Platforms:** L

**Tier:** debug

**UI:** advanced

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `port` | `string` | Serial device path to inspect. |
| 2 | `clear` | `bool` | Clear retained log lines after returning them. |
