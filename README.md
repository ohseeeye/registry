# registry

Runnable OCI registries assembled from
[`ohseeeye/oci`](https://github.com/ohseeeye/oci). Each configuration has its own
directory, `main.go`, and Dockerfile; HTTP lifecycle code lives in `internal/server`.

| Directory | Storage | Network / Auth | Lifetime |
| --- | --- | --- | --- |
| `sqlite/` | `ocisqlite`: SQLite metadata and files for content | Local HTTP listener | Persists in the data directory |
| `mem/` | `ocimem`: everything in memory | Local HTTP listener | Lost when the process exits |
| `tailscale/` | `ocisqlite`: SQLite metadata and files for content | Tailscale `tsnet` only (HTTPS + `WhoIs`/ACL grants) | Persists in the data directory |

`sqlite/` and `mem/` serve plain HTTP without authentication and bind to loopback
by default; put a TLS and authentication proxy in front when exposing them beyond
local development. `tailscale/` joins a Tailscale tailnet directly via `tsnet`,
binds no host TCP ports, serves HTTPS with automatic Tailscale certificates by
default, and authenticates callers with Tailscale `WhoIs` (with optional
Tailscale ACL capability enforcement).

## Run locally

From this repository's root, using Go 1.25 or newer:

```sh
go run ./sqlite -listen 127.0.0.1:5000 -data ./data
# Or, instead of SQLite:
go run ./mem -listen 127.0.0.1:5000
```

The SQLite backend creates its data directory. It contains `metadata.db`, blobs,
and upload sessions; preserve the entire directory. Memory storage needs no files.

```sh
curl http://127.0.0.1:5000/v2/
# {}
```

Both accept `-shutdown-timeout` (default `30s`). SIGINT and SIGTERM stop accepting
connections and let active requests finish before exiting. SQLite closes after
requests drain. If the deadline expires, connections are closed and the process
exits with an error. Whole-request timeouts are omitted to allow large transfers.

For reliable signal delivery outside development, build and run the binary directly:

```sh
mkdir -p bin
go build -o bin/registry-sqlite ./sqlite
./bin/registry-sqlite -data ./data
```

## Docker

Build with the repository root as the context:

```sh
docker build -f sqlite/Dockerfile -t ohseeeye/registry:dev-sqlite .
docker build -f mem/Dockerfile -t ohseeeye/registry:dev-mem .
docker build -f tailscale/Dockerfile -t ohseeeye/registry:dev-tailscale .

docker volume create registry-data
docker run --rm --name registry --stop-timeout 35 \
  -p 127.0.0.1:5000:5000 -v registry-data:/data \
  ohseeeye/registry:dev-sqlite
# Or, instead of SQLite:
docker run --rm --name registry --stop-timeout 35 \
  -p 127.0.0.1:5000:5000 ohseeeye/registry:dev-mem
# Or, Tailscale-only (no host port exposure needed):
docker run --rm --name registry --stop-timeout 35 \
  -v registry-data:/data \
  -e TS_AUTHKEY="$TS_AUTHKEY" \
  ohseeeye/registry:dev-tailscale
```

Images contain a static binary and run as UID/GID `65532:65532`. `sqlite` and
`mem` listen on `0.0.0.0:5000`; `tailscale` listens only on the tailnet (default
HTTPS on `:443`). Named volumes inherit the image's writable `/data` permissions;
bind mounts must be writable by that UID. To override flags, pass the full flag
set after the image, including `-listen 0.0.0.0:5000` and `-data /data` for SQLite
(or `-data /data` for Tailscale). Docker's stop timeout should exceed
`-shutdown-timeout` so it can finish draining.

## Tailscale-only (`tsnet`) build

The `tailscale/` build (`ohseeeye/registry:tailscale`) embeds a `tsnet.Server`
backed by SQLite (`ocisqlite`) and supports the same optional pull-through cache
configuration as `sqlite/`. It never binds a host TCP port.

```sh
go run ./tailscale -data ./data -hostname registry
```

### Registration and state

Auth key precedence is:

1. `-ts-authkey-file` CLI flag
2. `tailscale.auth_key_file` in YAML (relative paths resolve beside the YAML file)
3. `TS_AUTHKEY` environment variable
4. Interactive login (when no auth key is provided and `-ts-state-dir` is not yet registered, `tsnet` logs an authorization URL to approve the node in the Tailscale admin console)

`tsnet` state is stored in `-ts-state-dir` (default `<data>/tsnet`) so restarts
reuse the same tailnet node identity and HTTPS certificates without re-registering.
Optional `-ts-control-url` (for example Headscale) and `-ts-ephemeral` flags are
also supported. Explicit CLI flags override YAML `tailscale:` fields, which
override defaults.

### HTTPS vs. plain HTTP

By default (`-tls=true`), the registry serves HTTPS on `:443` via
`tsnet.Server.ListenTLS` using Tailscale MagicDNS and automatic HTTPS
certificates, so `docker pull` and `docker push` work directly against
`<hostname>.<tailnet>.ts.net` without `insecure-registries`.

For tailnets without HTTPS certificates enabled, pass `-tls=false` (or
`tailscale.tls: false` in YAML), which switches the default listen address to
`:80` (overridable via `-listen` or `tailscale.listen`).

### Tailscale `WhoIs` and ACL capability grants

Every `/v2` request is authenticated via `LocalClient.WhoIs` and fails closed
with HTTP `403 DENIED` if `WhoIs` fails.

- **Default open tailnet mode** (`enforce_capabilities: false`): any peer
  reachable on the tailnet is allowed.
- **Opt-in capability enforcement** (`-ts-enforce-capabilities` or
  `tailscale.enforce_capabilities: true`): fail-closed per-request authorization
  against the Tailscale ACL app capability configured by `-ts-capability` /
  `tailscale.capability` (default `ohseeeye.dev/cap/registry`).

An example configuration with Tailscale ACL grants is in
[`examples/tailscale.yaml`](examples/tailscale.yaml):

```json
{
  "grants": [
    {
      "src": ["group:eng"],
      "dst": ["tag:registry"],
      "app": {
        "ohseeeye.dev/cap/registry": [
          {
            "repos": ["team/**", "library/**"],
            "actions": ["pull", "push"]
          }
        ]
      }
    },
    {
      "src": ["group:admins"],
      "dst": ["tag:registry"],
      "app": {
        "ohseeeye.dev/cap/registry": [
          { "role": "admin" }
        ]
      }
    }
  ]
}
```

Each rule supports:

- `role`: `"reader"` (`pull`, `catalog`), `"writer"` (`pull`, `push`, `catalog`),
  or `"admin"` (`pull`, `push`, `delete`, `catalog`).
- `actions`: subset of `["pull", "push", "delete", "catalog"]`. When both `role`
  and `actions` are specified, their actions are unioned.
- `repos`: repository globs using the same syntax as pull-through `match`
  patterns (`path.Match`, `**`, trailing `/**`). Omitting `repos` defaults to
  `["**"]`; an explicit empty array (`"repos": []`) matches no repositories.

Cross-repo blob mounts (`POST /v2/<to>/blobs/uploads/?mount=...&from=<from>`)
require `push` on `<to>` and `pull` on `<from>`. `GET /v2/_catalog` requires
`catalog` and filters the returned repositories to those the peer may `pull`.
Multiple rules are OR'd; invalid or unrecognized rules are logged and ignored
rather than granting access.

## Optional pull-through cache configuration

Pass `-config /path/to/registry.yaml` to either binary. No config, an empty file,
or `upstreams: []` keeps the original empty, writable local registry. The config
is read once at startup; restart the process to apply changes or rotated secrets.
An example is in [`examples/registry.yaml`](examples/registry.yaml):

```yaml
version: 1
upstreams:
  - name: company
    match: ["company/**"]
    host: ghcr.io
    username: registry-reader
    password_file: /run/secrets/ghcr-password

  - name: dockerhub
    match: ["library/**"]
    host: registry-1.docker.io
```

Entries are checked in order; the first match wins. Globs match the entire
repository name using Go's [`path.Match`](https://pkg.go.dev/path#Match) syntax:
`*` matches within one path component, with `?` and character classes also
supported. Two small extensions cover subtrees: `team/**` matches `team` and all
its descendants, and `**` matches everything. Unmatched names use local storage.
Recursive `**` is supported only as the entire pattern or a final `/**`;
`team/**/image` and brace alternatives such as `{team,library}/**` are rejected.
Use separate patterns in `match` for alternatives.
Repository names pass upstream unchanged: pull `localhost:5000/library/alpine`,
for example. This initial config does not rewrite names or try another upstream
when the selected upstream returns an error.

Each upstream needs a unique `name`, one or more `match` patterns, and a `host`
(hostname or host:port, without a URL scheme or path). Omit credentials for
anonymous access, or supply both `username` and `password_file`. Passwords are
loaded from the mounted file into memory; a final LF or CRLF is removed, while
spaces are preserved. Relative secret paths resolve beside the YAML file.
Basic and bearer-token authentication use the OCI library's auth transport.
Unknown config fields, invalid globs, and unreadable or empty secrets fail startup.

Cache routes are read-only to downstream clients. The cache middleware normally
forwards writes upstream; this project wraps it with `ReadOnly` so a pull-through
route cannot mutate the source registry. Unmatched local repositories remain
writable. Upstream credentials do not authenticate downstream users; anyone who
can access this server can pull content available through those credentials.

Each upstream gets dedicated sparse-capable cache storage, separate from the
local registry and other upstreams. SQLite stores it under
`/data/caches/<name>-<identity>/`; memory caches disappear on exit. The identity
includes host, username, and HTTP/HTTPS selection so changing those settings
does not reuse another upstream's cache. Renaming an upstream creates a new
cache; old directories remain until removed manually while the server is stopped.

Optional per-upstream fields:

| Field | Default | Behavior |
| --- | --- | --- |
| `insecure` | `false` | Use plain HTTP for the upstream, useful for local testing; does not disable HTTPS certificate validation |
| `cache_tags` | `false` | Cache tag assignments indefinitely; there is no TTL in these storage backends |
| `fallback_tags_on_error` | `false` | Save successful tag assignments and use them on upstream network failures; does not fall back on HTTP errors or caller cancellation |

By default, tags resolve upstream on each lookup and verified manifest/blob
content is cached by digest. Listings always use the upstream. There is no
automatic cache expiration or size limit. Tag caching and fallback can serve
stale assignments indefinitely when enabled.

Mount the YAML and secret read-only, making the secret readable by container
UID `65532`. From the repository root, with `ghcr-password` supplied locally:

```sh
docker run --rm --name registry --stop-timeout 35 \
  -p 127.0.0.1:5000:5000 -v registry-data:/data \
  --mount type=bind,src="$PWD/examples/registry.yaml",dst=/etc/registry/config.yaml,readonly \
  --mount type=bind,src="$PWD/ghcr-password",dst=/run/secrets/ghcr-password,readonly \
  ohseeeye/registry:dev-sqlite \
  -listen 0.0.0.0:5000 -data /data -config /etc/registry/config.yaml
```

Images include system CA certificates and writable `/tmp` space for the cache's
temporary blob downloads. The cache implementation is `ocimiddleware.Cache` from
`github.com/ohseeeye/oci` (`v0.2.4`, with `ocisqlite` `v0.2.0` and `ociui` `v0.0.1`).

## Embedded web UI (`ociui`)

All three binaries (`sqlite`, `mem`, and `tailscale`) serve the embedded
[`ociui`](https://github.com/ohseeeye/oci/tree/main/ociui) web browser alongside
the `/v2` OCI API by default, with tag/manifest management actions (delete
tag/manifest, retag) enabled out of the box. Requests to `/v2` and `/v2/...`
always route exclusively to `ociserver`; all other paths are served by `ociui`.

Lock down management actions (read-only UI) or disable the UI altogether with
CLI flags (`-ui-allow-manage=false`, `-ui=false`) or in `registry.yaml` (CLI
flags override YAML):

```yaml
version: 1
ui:
  enabled: true       # default: true; set false to serve only /v2
  allow_manage: true  # default: true; set false for read-only browsing
```

In the `tailscale` build, UI requests are automatically authenticated via
Tailscale `WhoIs`. When `enforce_capabilities: true`, peers without capability
grants receive `403 Forbidden` on the UI, the UI catalog is filtered to
repositories the peer may `pull`, and optional management actions respect the
peer's `push` and `delete` grants.

## Versions and image tags

Use one Docker Hub image repository, `ohseeeye/registry`, and one project
version shared by every configuration. This version is independent of the OCI
library versions pinned in `go.mod`. Start at `v0.1.0`; bump the project version
when shipping changes to any configuration or shared code.

| Git release tag | Image tags |
| --- | --- |
| `v0.1.0` | `0.1.0-sqlite`, `0.1.0-mem`, `0.1.0-tailscale` |
| `v0.1.1` | `0.1.1-sqlite`, `0.1.1-mem`, `0.1.1-tailscale` |

`sqlite`, `mem`, and `tailscale` are moving aliases updated on every release. There is no bare
`latest` tag, so users always select a configuration. Treat versioned
tags as immutable; use a versioned tag or digest for deployments. Publish
releases in increasing version order so moving aliases keep pointing forward.
Additional configurations can use another suffix in the same image repository.

`.github/workflows/images.yml` tests and builds Linux amd64/arm64 images for all
configurations on pull requests and pushes to `main`. Separate Tests and Lint checks run race-enabled
Go tests, `gofmt` checks, and `go vet`; image builds wait for both checks to pass.
It publishes only on a stable `vX.Y.Z` tag,
to `docker.io/ohseeeye/registry`. Configure these GitHub Actions repository secrets:

- `DOCKERHUB_USERNAME`: the Docker Hub account used to push images.
- `DOCKERHUB_TOKEN`: a Docker Hub access token with push access to `ohseeeye/registry`.

Pull requests and pushes to `main` build without logging in or publishing.
Nothing is published by a local build. After pushing this project to its GitHub
repository, release with:

```sh
git tag v0.1.0
git push origin v0.1.0
```

## Development

```sh
go test -race ./...
go vet ./...
```

Dependencies use pinned module versions without sibling-directory replacements, so
the checkout and Docker contexts are self-contained.
