# Modified NetBird server

This repository is a fork of [netbirdio/netbird](https://github.com/netbirdio/netbird).
The branch `custom` is an upstream release tag plus a few commits. Only the
`netbird-server` image is built from it; every other NetBird component in the
deployment is the unmodified upstream release.

## What is modified

Changes relative to the upstream release tag (first modified 2026-11-27):

| Path | Change |
|---|---|
| `idp/dex/web/themes/light/` | `favicon.ico` / `favicon.png` replaced by a neutral dot-grid icon |
| `idp/dex/web/templates/` | Look of the embedded identity provider's pages (login, password, MFA, device flow, approval, error, logout): new stylesheet in `header.html`, animated dot-grid background script in `footer.html`, restyled markup in the page templates, fixed tab title "Sign in", 16px form fields on touch screens (no iOS zoom on focus). Forms, field names and template logic are unchanged |
| `management/internals/modules/peers/proxypool/` | Address pools reserved for reverse-proxy peers: configuration, reservation checks (new package) |
| `management/internals/modules/peers/proxy_peer_ip.go` | Moves a new proxy peer into its cluster's pool (new file) |
| `management/server/proxy_pool.go` | Pool check for manual IP changes (new file) |
| `management/internals/modules/peers/manager.go`, `management/server/peer.go`, `management/server/account.go` | Hook lines marked `[custom] ... proxy peer` (2 + 2 + 4) and the `proxypool` import, see "Rebase notes" |
| `…/proxypool/proxypool_test.go`, `…/peers/proxy_peer_ip_test.go`, `management/server/proxy_peer_ip_test.go` | Tests (new files) |
| `management/internals/shared/grpc/custom_flow.go` (+ `_test.go`) | Flow logging config for clients from `NB_FLOW_*` env (new files; branch `flow-trial`) |
| `management/internals/shared/grpc/conversion.go`, `token_mgr.go`, `components_envelope_response.go` | One hook line each, marked `[custom] flow logging` (branch `flow-trial`) |
| `custom/flowreceiver/` | `flowrx`, a flow receiver – separate Go module, not part of the server image (branch `flow-trial`) |
| `custom/` | Build file for the server image, local page preview, this document (new files) |
| `.github/workflows/custom-server-image.yml` | Image build (new file) |

No API or protocol is changed. The behaviour changes are opt-in: without
`NB_PROXY_PEER_IPS` and `NB_FLOW_URL` the server behaves exactly like upstream. `git diff v<upstream version> custom`
shows everything.

## Reverse-proxy peer address pools

Every reverse-proxy start registers a new ephemeral peer with a random overlay address, so
services cannot trust the proxy by its mesh IP. With `NB_PROXY_PEER_IPS` on the
**netbird-server** (management) container, not the proxy, every proxy cluster gets its own
address pool; services trust the pool of the cluster that serves them:

```
NB_PROXY_PEER_IPS=<cluster>=<IPv4 prefix>[,<cluster>=<IPv6 prefix>][,<other cluster>=...]
```

- `<cluster>` is the proxy's `NB_PROXY_DOMAIN`. One IPv4 and one IPv6 pool per cluster; a
  single address is a pool of one (`cluster=100.64.0.3`).
- Pools are network addresses (`100.64.0.4/30`, not `100.64.0.5/30`), at most /24 (IPv4) or
  /120 (IPv6), inside the account's network ranges, and never overlap.
- An invalid value stops the server at startup (a typo must not silently drop the reservation).

**Proxy peers.** When a proxy registers its peer (`CreateProxyPeer`), the peer moves to the
lowest address of its pool that no peer holds, with the normal peer IP update by the system
(validation, "peer IP updated" activity event, network map update). When every address is held,
the proxy peer of the same cluster that has been disconnected longest is deleted and its address
reused; connected proxy peers and other peers are never touched. A pool that is full of live
proxies, or blocked by other peers, leaves the new proxy peer on its random address and logs an
error. Several instances of one cluster therefore get different addresses from the same pool; a
single instance usually keeps the lowest one. The address can change within the pool across
restarts - trust the pool, not one address.

**Reservation.** No other peer gets a pool address: random allocation (new peers, IPv6 enabling,
network range change) skips the pools, and a manual IP change (API, dashboard) to a pool address
is refused with `IP … is reserved for the reverse proxy peers of cluster …` - for free pool
addresses too. Peers that were already inside a pool before it was configured keep their address
until moved (the server logs a warning for each when a proxy looks for a free address).

Unset, the server behaves exactly like upstream. Server log lines: `overlay address pool ...
reserved` (startup), `moved from ... to ... (pool ...)`, `pool ... is full`, `keeps a random
address`, `is used by peer ...; give that peer another address`.

## License

Upstream licensing is unchanged: BSD-3-Clause for the repository, except `management/`,
`signal/`, `relay/`, `combined/` and `proxy/`, which are AGPL-3.0 (see the `LICENSE` files
in those directories). The server binary built from this branch is therefore covered by the
AGPL-3.0. Its complete corresponding source is this branch at the commit named in the
image label `org.opencontainers.image.revision`.

## Preview

```bash
go run ./custom/preview
```

Serves the embedded IdP on http://localhost:8765 through the same code path as the server
(throwaway database, demo account), plus every template rendered with sample data under
`/render/`. Templates are embedded at build time, so restart after editing.

## Flow logging (branch `flow-trial`)

Upstream clients can report their connections ("network traffic events", `client/internal/netflow`)
to a flow receiver, but self-hosted management never sends them a `FlowConfig`: the open-source
integrations hook `ExtendNetBirdConfig` returns the config unchanged. `custom_flow.go` adds one after
that hook from env variables on **netbird-server**:

```
NB_FLOW_URL=http://<receiver>:7090   # unset = off (upstream behaviour)
NB_FLOW_SECRET=<shared secret>        # per-peer token: payload = peer ID, signature = HMAC-SHA256
NB_FLOW_GROUPS=<group id>,...         # optional; peers outside get an explicit "disabled"
NB_FLOW_INTERVAL=1m  NB_FLOW_COUNTERS=true  NB_FLOW_DNS=false  NB_FLOW_EXIT_NODES=false
NB_FLOW_ENABLED=false                 # switch clients off again (keep the URL set for that)
```

Clients are unchanged upstream builds. `custom/flowreceiver/` (`flowrx`) is a receiver for it with
SQLite storage, ICMP off by default (switchable, time-limited), retention and a read-only HTTP API;
see its README. Rebase notes: `grep -rn "\[custom\] flow logging" management/` = 3 hook lines;
`go test -run 'FlowSettings' ./management/internals/shared/grpc/` and `cd custom/flowreceiver && go test ./...`.

Trial images: tag `custom-<upstream version>-<label>.<n>` (e.g. `custom-0.84.1-flow.1`) builds
`ghcr.io/<owner>/netbird-server:<upstream version>-<label>.<n>` only and leaves the moving
`<upstream version>` tag on the main build.

## Build

Push a tag `custom-<upstream version>-<n>` on a commit that is based on the upstream tag
`v<upstream version>`:

```bash
git tag custom-0.83.1-1
git push origin custom custom-0.83.1-1
```

The workflow checks the base, builds `custom/Dockerfile.server` for linux/amd64 and pushes

- `ghcr.io/<owner>/netbird-server:<upstream version>-<n>` (never overwritten)
- `ghcr.io/<owner>/netbird-server:<upstream version>` (newest build for that version)

The binary reports the plain upstream version. The image is a drop-in replacement for
`netbirdio/netbird-server:<upstream version>` in both directions.

## Moving to a new upstream release

```bash
git fetch upstream --tags
git rebase --onto v0.84.1 v0.84.0 custom     # old base -> new base
                                              # conflicts: only the [custom] hook lines can collide (see below)
go test ./idp/dex/                            # templates still load
go test ./management/internals/modules/peers/... \
  && go test -run ProxyPeerPools ./management/server/   # proxy peer address pools
go run ./custom/preview                       # look at the pages
git tag custom-0.84.1-1
git push --force-with-lease origin custom
git push origin custom-0.84.1-1
```

Rebase notes for the address pools: the hook lines sit next to upstream code that may move.
Search `grep -rn "\[custom\] .*proxy peer" management/ --include=*.go | grep -v _test` after the
rebase; there must be 10 hits: the headers of `proxy_peer_ip.go` and `server/proxy_pool.go`, and
8 hook lines - `CreateProxyPeer` (2, peers/manager.go), random IPv4 and IPv6 allocation in
`AddPeer` (2, server/peer.go), `reallocateAccountPeerIPs`, `allocateIPv6WithRetry`,
`validateIPForUpdate`, `updatePeerIPv6InTransaction` (4, server/account.go). peer.go and
account.go also import `proxypool`. If upstream adds
another place that allocates or changes peer IPs, give it the same hook. The tests above fail when
a hook is missing.

Do not push upstream `v*` tags or `main` / `release-*` branches to the fork: the upstream
workflows in this repository trigger on those.
