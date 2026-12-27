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
| `idp/dex/web/templates/` | Look of the embedded identity provider's pages (login, password, MFA, device flow, approval, error, logout): new stylesheet in `header.html`, animated dot-grid background script in `footer.html`, restyled markup in the page templates, fixed tab title "Sign in", 16px form fields on touch screens (no iOS zoom on focus), each page sends a form only once (a second click or Enter is dropped, buttons disabled; script in `footer.html`). Forms, field names and template logic are unchanged |
| `management/internals/modules/peers/proxypool/` | Address pools reserved for reverse-proxy peers: configuration, reservation checks (new package) |
| `management/internals/modules/peers/proxy_peer_ip.go` | Moves a new proxy peer into its cluster's pool (new file) |
| `management/server/proxy_pool.go` | Pool check for manual IP changes (new file) |
| `management/internals/modules/peers/manager.go`, `management/server/peer.go`, `management/server/account.go` | Hook lines marked `[custom] ... proxy peer` (2 + 2 + 4) and the `proxypool` import, see "Rebase notes" |
| `…/proxypool/proxypool_test.go`, `…/peers/proxy_peer_ip_test.go`, `management/server/proxy_peer_ip_test.go` | Tests (new files) |
| `management/internals/custom/flowlog/` | Flow logging: settings persistence, FlowConfig + per-peer tokens, flow receiver (`flow.FlowService`), `flows.db`, traffic events / topology API, tests (new package) |
| `management/internals/server/custom_flow.go`, `management/server/types/custom_flow_settings.go` | Server wiring and the `FlowLogSettings` type (new files) |
| `management/internals/shared/grpc/conversion.go`, `token_mgr.go`, `components_envelope_response.go`, `management/internals/server/server.go`, `modules.go`, `management/server/settings/manager.go`, `management/server/types/settings.go`, `management/server/http/handlers/accounts/accounts_handler.go` | Hook lines marked `[custom] flow logging`, see "Flow logging" |
| `shared/management/http/api/openapi.yml`, `types.gen.go` | Flow settings fields in `AccountExtraSettings`, `GET /api/events/network-traffic/stream`, `GET /api/topology`; `network-traffic` no longer marked cloud-only; types regenerated |
| `management/internals/custom/proxyinstances/`, `management/internals/server/custom_proxyinstances.go` | `GET /api/proxy-instances`: the reverse-proxy instances by their embedded peers – cluster, NetBird address, the host's network addresses, connection state (read-only, needs read on services; new files) |
| `management/internals/server/server.go` | One hook line marked `[custom] proxy instances` |
| `shared/management/networkmap/custom_private_alias.go`, `shared/management/proxydnsnames/` | Private services' DNS: each service name is a CNAME to its proxy cluster's DNS name (`NB_PROXY_DNS_NAMES`, else generated `<hash>.nb-proxy.<apex>`), only that name has the A records; configured names are reserved for records and zones – see "Private service DNS" (new files) |
| `shared/management/networkmap/networkmapcompute.go` | One hook line marked `[custom] private service alias` |
| `management/internals/modules/zones/records/manager/manager.go`, `management/internals/modules/zones/manager/manager.go` | Refusal of records / zones under a reserved proxy DNS name: one check + import each, marked `[custom] private service alias` |
| `…/custom_private_alias*_test.go`, `client/internal/dns/local/custom_private_alias_test.go`, `…/proxydnsnames_test.go`, `…/records/manager/custom_proxydnsnames_test.go` | Tests (new files; expectations in `networkmapcompute_test.go`, `account_private_zones_test.go`, `account_private_netmap_test.go` adapted, marked `[custom]`) |
| `management/server/idp/custom_extra_clients.go`, `idp/dex/custom_extra_clients.go` | Extra OIDC clients of the embedded IdP from `NB_IDP_EXTRA_CLIENTS_FILE` (other apps sign in with NetBird accounts), removal of clients dropped from that file – see "Extra OIDC clients" (new files) |
| `management/server/idp/embedded.go`, `management/cmd/admin/admin.go`, `idp/dex/provider.go` | Hook lines marked `[custom] extra OIDC clients` (5 + 1 + 2 = 8 lines, see "Extra OIDC clients") |
| `…/custom_extra_clients_test.go` (both packages) | Tests (new files) |
| `management/internals/modules/reverseproxy/service/custom_backend_path.go` | Reverse proxy targets: option `backend_path`, see "Backend path" (new file) |
| `…/reverseproxy/service/service.go`, `management/server/store/sql_store_service_target.go` | Hook lines marked `[custom] backend path` (7 + 4) |
| `shared/management/http/api/openapi.yml`, `types.gen.go` | Field `backend_path` in `ServiceTargetOptions`; types regenerated |
| `…/custom_backend_path_test.go` (service + store) | Tests (new files; one line each for input and check in `sql_store_service_test.go`) |
| `custom/` | Build file for the server image, local page preview, this document (new files) |
| `.github/workflows/custom-server-image.yml` | Image build (new file) |

No protocol is changed; the API gains the endpoints and settings fields upstream's cloud has
The behaviour changes are opt-in: without `NB_PROXY_PEER_IPS`, `NB_IDP_EXTRA_CLIENTS_FILE` and
`NB_FLOW_URL` the server behaves like upstream (the traffic events endpoints answer, with no events);
private services' DNS answers are always rewritten; `NB_PROXY_DNS_NAMES` only names the target (see "Private service DNS"). `git diff v<upstream version> custom`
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

## Private service DNS

Upstream answers a private ("NetBird only") service name with A records in a non-authoritative
zone. Questions of other types (AAAA, HTTPS) fall through the client's local resolver, whose CNAME
fallback applies the apex's wildcard without checking that the name exists. With a user zone
`*.<apex>` CNAME (or anything else answering the name), A pointed at the proxy peer while AAAA
returned that CNAME; macOS and iOS ask both and follow the CNAME, reach a host that is not the
proxy peer and get the proxy's 404. The proxy only listens on its IPv4 overlay address, so an
AAAA record is no fix.

The fork rewrites each peer's private-service zones just before they are sent: the service name
becomes a CNAME to its **proxy cluster's DNS name**, which carries one A record per connected
proxy peer of the cluster (TTL unchanged, 5 s). Every question for the service name hits the exact
CNAME; AAAA and other types end in NODATA. Other names under the apex keep the user zone's records
and wildcard. Works with every client version (server-side only).

```
NB_PROXY_DNS_NAMES=<cluster>=<name>[,<cluster>=<name>...]     # on netbird-server, e.g.
NB_PROXY_DNS_NAMES=stg0.proxy.example.com=stg0.proxy.mesh.example.net
```

- A configured name is sent to the allowed peers as a **zone of its own** (non-authoritative), so
  clients ask NetBird for it even when no other zone covers it. Pick a name that does not exist in
  public DNS (it would be shadowed for those peers) and that sits **at least two labels below any
  zone with a wildcard**: the client's fallback swaps the first label for `*`.
- Configured names are **reserved**: creating a DNS record with that name, or the wildcard one label
  above it (`*.<parent>`), or a zone with that domain is refused with a message naming the cluster.
- A cluster without an entry (or an invalid entry – logged at start, then ignored) gets a generated
  name `<10 hex of the address set>.nb-proxy.<apex>` inside the service's zone.
- Several instances of a cluster: one A record per connected instance under the one name.

The real bug sits in the client (`lookupCNAMEChain`, RFC 4592 §2.2.1); once upstream fixes it there
this rewrite could go (the readable cluster names are worth keeping anyway).

## Extra OIDC clients

The embedded IdP only knows NetBird's own clients (dashboard, CLI). Other applications that
should sign people in with their NetBird account – for example a Proxmox VE OpenID realm – get
a client of their own from a JSON file named by `NB_IDP_EXTRA_CLIENTS_FILE` on the
**netbird-server** container:

```json
[
  {
    "id": "pve",
    "name": "Proxmox VE",
    "secret": "<at least 32 random characters>",
    "redirectURIs": ["https://pve.example.com/callback"]
  }
]
```

- Extra clients are **confidential**: the application must send the secret. The file must not be
  readable by others (mode 0600 or 0640), else the server does not start; any other invalid
  entry (id, secret shorter than 32, redirect URI that is not absolute `https`, unknown field)
  stops it too.
- They follow the account's **MFA** setting like the dashboard and CLI (same hook as
  `SetMFAEnabled`, also applied at startup).
- They are **never an audience of the management API**: `GetClientIDs` stays dashboard + CLI, so
  a token issued to an extra client cannot be used against NetBird.
- Sign-in sessions are shared between clients (upstream default `ssoSharedWithDefault: all`), so
  someone signed in to the dashboard is not asked again (MFA still applies per the client).
- The file is read at startup: a changed secret or redirect URI is applied at the next start, a
  client removed from the file is **deleted** then. Deletion covers every stored confidential
  client that is not configured – NetBird's own clients are public, so only clients from this
  file can be confidential.
- Rebase check: `grep -rn "\[custom\] extra OIDC" --include=*.go . | grep -v _test | grep -v custom_extra_clients.go`
  must show 8 lines; the tests in `idp/dex` and `management/server/idp` fail when a hook is missing.
- Who may sign in is up to the application (e.g. PVE realm with `autocreate 0` and users created
  by hand): every NetBird account can authenticate against an extra client.

## Backend path

An HTTP target can name a path on the backend: `options.backend_path: "/app"` forwards public `/page`
as `/app/page`. The matched prefix is handled first (stripped, or kept with `path_rewrite: preserve`).
The upstream proxy already joins the target URL's path with the request path, upstream's management
only always sends `/` (upstream issue #6050). So **the proxy stays the unmodified upstream image**.

- Stored without a trailing slash; `/` or empty = off = upstream behaviour. Refused: `..`, `.` and empty
  segments, `? # % ; \`, spaces, and use on TCP/UDP/TLS services.
- **It is not an access boundary**: the proxy passes `/../other` on as sent. The backend must keep
  sites apart itself.
- Redirects and cookies are not rewritten: an application that puts its own folder into `Location`
  shows it to the visitor. Relative redirects are fine.
- New column `targets.backend_path`, added at the first start. Upstream images ignore it (and send `/`).
- Rebase check: `grep -rn "\[custom\] backend path" --include=*.go management | grep -v _test | grep -v custom_backend_path.go`
  must show 11 lines.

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

## Flow logging

Upstream clients report their connections ("network traffic events", `client/internal/netflow`)
once management sends them a `FlowConfig`; self-hosted management never does, and it has no
receiver or API for the events. `management/internals/custom/flowlog` adds all of it:

- **Settings** per account, editable through `PUT /api/accounts/{id}` (`settings.extra`, i.e. the
  dashboard): upstream's `network_traffic_logs_enabled`, `_logs_groups`, `_packet_counter_enabled`
  plus `network_traffic_interval_seconds` (10–600, default 60), `_icmp_until` (RFC 3339,
  `"forever"` or `""`), `_dns_enabled`, `_exit_node_enabled`, `_retention_days` (default 7),
  `_rollup_days` (default 365). Fields omitted in a request keep their value. Stored in the
  fork's own table `custom_flow_settings` in the main store (no upstream schema change); an
  account that never changed them uses the `NB_FLOW_*` defaults below.
- **FlowConfig** for every peer from those settings, sent with the sync response and every
  credentials refresh; a change of a client-side setting makes every peer's refresh loop push at
  once. Peers outside the groups, or a disabled
  account, get an explicit "disabled" config. Each peer gets a token: payload
  `<peer id>.<interval seconds>`, signature HMAC-SHA256 with a server-internal key (table
  `custom_flow_keys`, created on first start) – no shared secret. Changing the interval changes
  every token, so clients rebuild their flow client and use the new interval.
- **Receiver**: `flow.FlowService` on management's gRPC server (same port as management).
  Unknown/deleted peers and peers that may not report are refused; events go to `flows.db`
  (SQLite, WAL, next to `store.db`/`access_logs.db`, `NB_FLOW_SQLITE_FILE` overrides) in batches
  and are acknowledged after the commit; event IDs dedupe resends. ICMP is dropped (but
  acknowledged) unless `network_traffic_icmp_until` allows it. Retention and an hourly rollup
  table (`flows_hourly`) run every 10 minutes.
- **API**: `GET /api/events/network-traffic` per the existing spec (paging, filters, enriched
  source/destination: peers incl. hidden reverse-proxy peers `proxy <cluster>`, host/subnet/domain
  resources with the client's public ID mapped to the API ID, routes/exit nodes; policy from the
  reported rule ID; user of the peer; geo), permission `events.read`;
  `GET /api/events/network-traffic/stream` (Server-Sent Events, `event: traffic` + JSON array per
  stored batch, `: ping` every 25 s); `GET /api/topology` (hidden reverse-proxy peers), permission
  `peers.read`.

Environment on **netbird-server**:

```
NB_FLOW_URL=https://<management host>:443   # where clients send events; unset = no FlowConfig (upstream behaviour)
# defaults for accounts that never saved flow settings:
NB_FLOW_ENABLED=true  NB_FLOW_GROUPS=<group id>,...  NB_FLOW_INTERVAL=1m  NB_FLOW_COUNTERS=true
NB_FLOW_DNS=false  NB_FLOW_EXIT_NODES=false  NB_FLOW_ICMP_UNTIL=  NB_FLOW_RETENTION_DAYS=7  NB_FLOW_ROLLUP_DAYS=365
```

`NB_FLOW_URL` is usually the management URL itself: the receiver shares management's port, and a
reverse proxy in front only has to pass `/flow.FlowService/` (gRPC) like `/management.ManagementService/`.
macOS/iOS clients bind their flow connection to the physical interface, so the URL must be
reachable outside the tunnel. An invalid value disables flow logging (logged); it never stops
the server. `NB_FLOW_SECRET` of the trial is no longer used.

Known limits: source/destination filters on IPv6 subnet resources match only rows that carry the
resource ID; `flow_id` in the API is the stored event's ID (unique per row – the dashboard keys
rows by it), not the client's connection ID; kernel-mode peers report no rule IDs, so their events
have no policy.

Rebase notes: `grep -rn "\[custom\] flow logging" management/ --include='*.go' | grep -v _test | grep -v "^management/internals/custom/" | grep -v 'custom/flowlog"'`
= 15 lines: the headers of `server/custom_flow.go` and `types/custom_flow_settings.go`, and 13
hooks – `ApplyFlowConfig` after each `ExtendNetBirdConfig` (3: `conversion.go`, `token_mgr.go`,
`components_envelope_response.go`), a `case <-flowlog.ConfigChanged(accountID)` in the relay and
auth token refresh loops of `token_mgr.go` (2, each followed by the loop's usual push: network map
updates carry no `NetbirdConfig`, so this is what brings a changed FlowConfig to connected peers
within seconds instead of at the next credentials refresh), `registerCustomFlowLogging` in `NewServer` (1, `server.go`),
`WrapExtraSettings` in `SettingsManager` (1, `modules.go`), `CopyIntegrationFieldsFrom` in
`settings/manager.go` `GetExtraSettings` (1), `FlowLog` field + `Copy` + `CopyIntegrationFieldsFrom`
(3, `types/settings.go`), `ExtraFromAPI` / `ExtraToAPI` (2, `accounts_handler.go`). Plus the
`flowlog` import in 5 of those files. If upstream adds a place that builds a `NetbirdConfig`
(`grep -rn ExtendNetBirdConfig management/`), give it the same hook. The OpenAPI additions are
additive; regenerate with `shared/management/http/api/generate.sh`. Tests:
`go test ./management/internals/custom/flowlog/` (unit + end-to-end: NetBird's flow client →
FlowService → flows.db → REST/SSE) and
`go test -tags integration -run Test_CustomFlow ./management/server/http/testing/integration/`
(settings through the real accounts handler and account manager, FlowConfig push).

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
git rebase --onto v0.86.0 v0.85.0 custom     # old base -> new base
                                              # conflicts: only the [custom] hook lines can collide (see below)
go test ./idp/dex/                            # templates still load, extra OIDC clients
go test ./management/server/idp/              # extra OIDC clients
go test ./management/internals/modules/peers/... \
  && go test -run ProxyPeerPools ./management/server/   # proxy peer address pools
go test ./management/server/types/ ./shared/management/networkmap/   # private service alias
go run ./custom/preview                       # look at the pages
git tag custom-0.86.0-1
git push --force-with-lease origin custom
git push origin custom-0.86.0-1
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
