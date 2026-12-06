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
| `management/internals/modules/peers/proxy_peer_ip.go` | Optional fixed overlay address for embedded reverse-proxy peers, see below (new file) |
| `management/internals/modules/peers/manager.go` | Two hook lines in `CreateProxyPeer` calling the above, marked `[custom]` |
| `management/internals/modules/peers/proxy_peer_ip_test.go`, `management/server/proxy_peer_ip_test.go` | Tests for it (new files) |
| `custom/` | Build file for the server image, local page preview, this document (new files) |
| `.github/workflows/custom-server-image.yml` | Image build (new file) |

No API or protocol is changed. The only behaviour change is opt-in: without
`NB_PROXY_PEER_IPS` the server behaves exactly like upstream. `git diff v<upstream version> custom`
shows everything.

## Fixed proxy peer address

Every reverse-proxy start registers a new ephemeral peer with a random overlay address, so
services cannot trust the proxy by its mesh IP. Set on the **netbird-server** (management)
container, not the proxy:

```
NB_PROXY_PEER_IPS=<cluster>=<IPv4>[,<cluster>=<IPv6>][,<other cluster>=...]
```

`<cluster>` is the proxy's `NB_PROXY_DOMAIN`. At most one IPv4 and one IPv6 address per
cluster, inside the account's network ranges and not reserved (network address, broadcast,
the address before it).

When a proxy registers its peer (`CreateProxyPeer`), the peer is moved to the pinned address(es)
with the normal peer IP update (`UpdatePeerIP` / `UpdatePeerIPv6` by the system: validation,
"peer IP updated" activity event, network map update). An earlier proxy peer of the same
cluster that still holds the address is deleted first. A regular peer or a proxy of another
cluster holding it is never touched: the new proxy peer then keeps its random address and the
server logs an error. Failures never stop the proxy from registering.

Only for clusters with a single proxy instance (two instances of one cluster would take the
address from each other). Invalid configuration is ignored with an error in the log.

Server log lines to look for: `get the fixed address(es)` (at the first proxy registration),
`moved from ... to ...`, `deleting earlier embedded proxy peer`, `keeps its random address`.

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
                                              # conflicts: only the two [custom] lines in peers/manager.go can collide
go test ./idp/dex/                            # templates still load
go test ./management/internals/modules/peers/ \
  && go test -run EmbeddedProxyPeer ./management/server/   # fixed proxy peer address
go run ./custom/preview                       # look at the pages
git tag custom-0.84.1-1
git push --force-with-lease origin custom
git push origin custom-0.84.1-1
```

Do not push upstream `v*` tags or `main` / `release-*` branches to the fork: the upstream
workflows in this repository trigger on those.
