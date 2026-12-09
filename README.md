# registry

Runnable OCI registries assembled from
[`ohseeeye/oci`](https://github.com/ohseeeye/oci). Each configuration has its own
directory, `main.go`, and Dockerfile; HTTP lifecycle code lives in `internal/server`.

| Directory | Storage | Lifetime |
| --- | --- | --- |
| `sqlite/` | `ocisqlite`: SQLite metadata and files for content | Persists in the data directory |
| `mem/` | `ocimem`: everything in memory | Lost when the process exits |

Both serve plain HTTP and are unauthenticated by default (optional HTTP Basic
authentication can be configured in `registry.yaml`). Local binaries bind to
loopback by default. Put a TLS-terminating proxy in front when exposing a
registry beyond local development so credentials and image traffic are not sent
in plaintext.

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

docker volume create registry-data
docker run --rm --name registry --stop-timeout 35 \
  -p 127.0.0.1:5000:5000 -v registry-data:/data \
  ohseeeye/registry:dev-sqlite
# Or, instead of SQLite:
docker run --rm --name registry --stop-timeout 35 \
  -p 127.0.0.1:5000:5000 ohseeeye/registry:dev-mem
```

Images contain a static binary, run as UID/GID `65532:65532`, and listen on
`0.0.0.0:5000`. Named volumes inherit the image's writable `/data` permissions;
bind mounts must be writable by that UID. To override flags, pass the full flag
set after the image, including `-listen 0.0.0.0:5000` and `-data /data` for SQLite.
Docker's stop timeout should exceed `-shutdown-timeout` so it can finish draining.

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

Both `sqlite` and `mem` serve the embedded [`ociui`](https://github.com/ohseeeye/oci/tree/main/ociui)
web browser alongside the `/v2` OCI API by default, with tag/manifest management
actions (delete tag/manifest, retag) enabled out of the box. Requests to `/v2`
and `/v2/...` always route exclusively to `ociserver`; all other paths are
served by `ociui`.

Lock down management actions (read-only UI) or disable the UI altogether with
CLI flags (`-ui-allow-manage=false`, `-ui=false`) or in `registry.yaml` (CLI
flags override YAML):

```yaml
version: 1
ui:
  enabled: true       # default: true; set false to serve only /v2
  allow_manage: true  # default: true; set false for read-only browsing
  session_ttl: 24h    # optional browser login session lifetime when auth is configured
```

When `auth` is configured, the web UI automatically requires sign-in at `/_login`
using the same `htpasswd_file` and inline `users` credentials and issues an
`HttpOnly; SameSite=Lax` session cookie.

## Optional HTTP Basic authentication

Add an `auth` section to `registry.yaml` to require HTTP Basic credentials on
every `/v2` OCI route. Omit `auth` to keep the registry unauthenticated.

```yaml
version: 1
auth:
  realm: registry # optional; defaults to "registry"
  basic:
    # Optional path to an htpasswd-style file ("username:hash" per line).
    # Relative paths resolve beside the YAML file.
    htpasswd_file: /run/secrets/htpasswd
    # Optional inline user entries.
    users:
      - username: alice
        password_hash: "$argon2id$v=19$m=65536,t=3,p=4$..."
      - username: bob
        password_hash: "$2y$10$..."
```

When `auth` is configured, `auth.basic` must supply at least one user from
`htpasswd_file` and/or `users`—empty user sets, duplicate usernames (within
either source or across both), missing files, and unsupported hashes fail
startup.

Supported password hash formats (detected automatically by prefix):

- **Argon2id** (`$argon2id$v=19$m=...,t=...,p=...$<salt>$<hash>` PHC string)
- **bcrypt** (`$2a$`, `$2b$`, `$2y$`), compatible with Apache `htpasswd -nbB`
  and Docker Distribution htpasswd files

Plaintext passwords and legacy/weak hashes (`$apr1$`, `{SHA}`, `$1$`, `$5$`,
`$6$`) are rejected at startup. In `htpasswd_file`, blank lines and lines
beginning with `#` are ignored; each remaining line must be `username:hash`.

Generate ready-to-paste hashes with the built-in `hash-password` subcommand on
either binary (or with standard tools such as `htpasswd -nbB`):

```sh
# Interactive prompt (default: argon2id):
go run ./sqlite hash-password

# Pipe from stdin, or select bcrypt with an optional cost:
printf '%s\n' 'my-secret' | go run ./sqlite hash-password
printf '%s\n' 'my-secret' | go run ./mem hash-password -algo bcrypt -cost 12
```

When reading from stdin, a single trailing LF or CRLF is trimmed while spaces
are preserved.

HTTP Basic sends credentials on every request, so terminate TLS in front of the
registry whenever clients connect over an untrusted network. Inline users are
structured as objects (`username`, `password_hash`) and the middleware attaches
the authenticated principal to the request context so per-user roles or
repository permissions can be layered on later without changing the schema.

## Versions and image tags

Use one Docker Hub image repository, `ohseeeye/registry`, and one project
version shared by every configuration. This version is independent of the OCI
library versions pinned in `go.mod`. Start at `v0.1.0`; bump the project version
when shipping changes to any configuration or shared code.

| Git release tag | Image tags |
| --- | --- |
| `v0.1.0` | `0.1.0-sqlite`, `0.1.0-mem` |
| `v0.1.1` | `0.1.1-sqlite`, `0.1.1-mem` |

`sqlite` and `mem` are moving aliases updated on every release. There is no bare
`latest` tag, so users always select a storage configuration. Treat versioned
tags as immutable; use a versioned tag or digest for deployments. Publish
releases in increasing version order so moving aliases keep pointing forward.
Additional configurations can use another suffix in the same image repository.

`.github/workflows/images.yml` tests and builds both Linux amd64/arm64 images on
pull requests and pushes to `main`. Separate Tests and Lint checks run race-enabled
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
