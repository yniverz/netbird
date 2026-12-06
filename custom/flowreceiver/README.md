# flowrx – flow receiver for NetBird clients

NetBird clients can report every connection that crosses the NetBird interface
("network traffic events"): source/destination IP and port, protocol, direction,
bytes and packets, connection starts/ends, and (userspace-mode clients only) the
policy rule and dropped packets. Each client merges events with the same
source, destination, destination port, protocol and direction per reporting
window and streams them over gRPC (`flow/proto/flow.proto`).

Self-hosted management never tells clients where to send them. The fork's
`management/internals/shared/grpc/custom_flow.go` adds that from `NB_FLOW_*`
env variables; `flowrx` is a receiver for it. It is a separate Go module, so the
upstream `go.mod` stays untouched.

## What it does

- gRPC `FlowService.Events`: checks the per-peer token (`Bearer <sig>.<peer id>`,
  HMAC-SHA256 with the shared secret), acknowledges each event after it is
  committed (clients resend unacknowledged events; duplicates are ignored).
- Stores rows in SQLite (`<data>/flows.db`, WAL, batched commits every 3 s).
- **ICMP is dropped by default** (acknowledged, not stored): pings are most of
  the rows in a monitored network. `flowrx icmp on 2h` stores them for two hours,
  `flowrx icmp on forever` until `flowrx icmp off`.
- Deletes rows older than `FLOWRX_RETENTION` (default 7 days) every hour.
- Read-only HTTP API for other tools (see `http.go`): `/api/status`,
  `/api/flows` (rows, paged by id), `/api/summary` (per pair), `/api/live`
  (Server-Sent Events of stored batches), optional bearer token.
- `flowrx top -since 1h -names names.json` prints the busiest pairs.

It knows nothing about any particular network: names, sites and pictures are up
to whoever reads the API.

## Configuration

| Variable | Default | |
|---|---|---|
| `FLOWRX_LISTEN` | `127.0.0.1:7090` | gRPC for clients; Linux binds with `IP_FREEBIND` (mesh address before the interface is up) |
| `FLOWRX_HTTP` | `127.0.0.1:7091` | HTTP API, empty = off |
| `FLOWRX_API_TOKEN` / `_FILE` | – | bearer token for the API (`/healthz` stays open) |
| `FLOWRX_SECRET` / `_FILE` | – | same value as management's `NB_FLOW_SECRET`, ≥ 16 characters |
| `FLOWRX_DATA` | `/var/lib/flowrx` | database + ICMP switch file |
| `FLOWRX_RETENTION` | `168h` | |

Management side (`netbird-server` environment), see `custom_flow.go`:
`NB_FLOW_URL=http://<receiver>:7090`, `NB_FLOW_SECRET`, optional `NB_FLOW_GROUPS`
(group IDs), `NB_FLOW_INTERVAL` (1m), `NB_FLOW_COUNTERS` (true), `NB_FLOW_DNS`,
`NB_FLOW_EXIT_NODES` (false), `NB_FLOW_ENABLED=false` to switch clients off
again (keep the URL set while doing that – without any flow config clients keep
their last one until they restart).

**Where clients reach it**: put the receiver outside the tunnel, e.g. behind the same reverse
proxy as management (route `PathPrefix(/flow.FlowService/)` on the management host to flowrx as
h2c, `NB_FLOW_URL=https://<management host>:443`). NetBird dials its own connections – the flow
client included – around the tunnel: Linux marks them (a mesh address still works there), but
macOS/iOS bind them to the physical interface (`client/net/net_darwin.go`), so a receiver on a
mesh address is unreachable for those clients.

## Build

    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o flowrx .
    go test ./...    # end-to-end test against NetBird's own flow client

## Limits worth knowing

- Bytes of a connection are known when it ends; long-lived connections show
  little until they close.
- Kernel-mode clients (Linux with the WireGuard kernel module) report no rule
  IDs and no drops; userspace clients (macOS, Windows, iOS, netstack) do.
- Both ends of a mesh connection report it (once as egress, once as ingress).
- Clients keep unacknowledged events in memory without a limit: don't leave
  clients enabled while the receiver is down for long.
