# xwg

An eBPF-based XDP firewall and TC rate-limiter for WireGuard. `xwg` attaches
XDP and TC eBPF programs to an interface, validates that UDP ingress traffic
on the WireGuard port actually looks like WireGuard, and limits each peer's
bandwidth with a token bucket.

- **XDP packet validation** — drops UDP packets to the WireGuard port whose
  payload doesn't match a WireGuard message type/size, before they reach the
  socket.
- **Per-peer ratelimit** — a TC program token-buckets each peer
  (`src_ip:src_port` → WireGuard port) independently, so no single peer can
  saturate the network. Handshake and keepalive messages (types 1-3) are never
  limited; only data packets (type 4) are rate-limited.
- **ECN preservation** — merges ECN bits from proxied traffic into the outer
  packet per RFC 6040, so ECN-aware clients (e.g. Surge) keep working.
- **Connection logs** — a ring buffer reports peer activity to userspace.

## How it works

```
WireGuard  ingress XDP-->  [UDP payload validation]     --> pass/drop
WireGuard  ingress TC-->   [token bucket, ECN merge]    --> pass/shot
```

Peers are tracked in an LRU hash keyed by `(src_ip, src_port, dst_port)`. A
peer that goes quiet for 60s and comes back is treated as a fresh connection
(bucket reset), which handles client roaming/reconnection cleanly.

## Requirements

- Linux, `CAP_NET_ADMIN` + `CAP_BPF` (XDP/TC attach). Easiest to just run as root.
- `clang` and `go tool bpf2go` only if you're rebuilding the eBPF object. (see Build below)

## Build

```
go build -o xwg .
```

The generated bindings (`bpf/xwg_bpfel.go`, `bpf/xwg_bpfel.o`) are committed,
so this works without clang. If you change `bpf/xwg.bpf.c`, regenerate them
first with `go generate ./...` (needs `clang`).

## Usage

```
xwg -i <iface> [-p port] [-r rate] [-b burst] [-m mode]
```

| Flag          | Shorthand | Default | Description                                              |
|---------------|-----------|---------|----------------------------------------------------------|
| `--interface` | `-i`      | —       | Ingress interface (required)                             |
| `--port`      | `-p`      | `51820` | Remote WireGuard UDP port                                |
| `--rate`      | `-r`      | `2Mbps` | Ingress rate per peer, e.g. `2Mbps`, `500KBps`           |
| `--mode`      | `-m`      | `auto`  | XDP mode: `auto`, `driver`, `generic`, `offload`         |
| `--burst`     | `-b`      | —       | Burst size, e.g. `4MiB` (defaults to one second of `-r`) |

`-r 0` disables rate limiting entirely (packet validation and ECN merging still run).

### Example

```
sudo xwg -i eth0 -p 51820 -r 2Mbps -b 4MiB
```
