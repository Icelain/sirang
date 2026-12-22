# sirang

An experimental TCP tunnel over QUIC, with **reverst-style** HTTP reverse tunnels:
tunnel groups, host-based routing, round-robin load balancing, and optional registration auth.

## Install

```bash
cargo install sirang
# or
cargo build --release
```

## Forward tunnel

Traffic: **local TCP → QUIC → remote TCP target**.

```bash
# Remote
sirang forward remote -k key.pem -c cert.pem -f 127.0.0.1:80 -q 0.0.0.0:4433

# Local (verifies remote TLS against system root CAs; pass --ca-cert for self-signed certs)
sirang forward local -r tunnel.example.com:4433 -l 127.0.0.1:8080
```

## Reverse tunnel

### Legacy mode (per-client TCP ports)

```bash
sirang reverse remote -k key.pem -c cert.pem -q 0.0.0.0:4433 -t 0.0.0.0:5000
sirang reverse local -r host:4433 -l 127.0.0.1:3000
# optional: -H/--http to parse and print HTTP on the local side
```

Multiple locals each get their own remote TCP port (preferred port, then ephemeral).

### Reverst-style HTTP groups (load-balanced)

Like [reverst](https://github.com/flipt-io/reverst): clients register into a **tunnel group**;
a shared HTTP listener on the remote routes by `Host` / `X-Forwarded-Host` and
**round-robins** requests across registered locals.

**Remote** (QUIC tunnel + HTTP front door):

```bash
# Quick local setup (default group "localhost", hosts localhost + 127.0.0.1)
sirang reverse remote -k test_key.pem -c test_cert.pem \
  -q 127.0.0.1:7171 --http 127.0.0.1:8181 \
  --group localhost --user user --password pass

# Or with a groups YAML file (reverst-compatible shape)
sirang reverse remote -k test_key.pem -c test_cert.pem \
  -q 127.0.0.1:7171 --http 127.0.0.1:8181 -g examples/groups.yml
```

**Local** (register + proxy to a local HTTP service):

```bash
# Local (use --ca-cert test_cert.pem for self-signed test certs)
sirang reverse local -r localhost:7171 -l 127.0.0.1:8080 \
  --ca-cert test_cert.pem \
  --group localhost --user user --password pass
```

Then:

```bash
curl -H 'Host: localhost' http://127.0.0.1:8181/
```

Run several locals with the same `--group` to load-balance.

#### Groups YAML

```yaml
groups:
  "localhost":
    hosts:
      - "localhost"
      - "127.0.0.1"
    authentication:
      basic:
        username: "user"
        password: "pass"
      # bearer:
      #   token: "some-token"
```

Each group's own name is also automatically routable as a `Host` even if not repeated in `hosts`. When using `--http` without `--groups`, the default group binds `localhost`, `127.0.0.1`, and the `--group` name (deduplicated).

| Remote flags | Description |
|--------------|-------------|
| `--key` / `-k` | Path to the TLS private key (required) |
| `--cert` / `-c` | Path to the TLS certificate (required) |
| `--quic` / `-q` | QUIC tunnel listen address (default `0.0.0.0:4433`) |
| `--tcp` / `-t` | Preferred per-client TCP listen address in legacy mode (default `0.0.0.0:5000`) |
| `--http` / `-H` | Shared HTTP listen address (enables group mode) |
| `--groups` / `-g` | Path to groups YAML (requires `--http`; conflicts with `--group`/`--user`/`--password`/`--token`) |
| `--group` | Default group name when not using `--groups` (requires `--http`; default `localhost`) |
| `--user` / `--password` | Basic auth for the default group (requires both flags and `--http`; `--password` also reads `SIRANG_PASSWORD`) |
| `--token` | Bearer auth for the default group (requires `--http`; also reads `SIRANG_TOKEN`) |
| `--management` / `-m` | Management HTTP address (`GET /metrics`, `GET /healthz`, `GET /health`, `GET /readyz`, plus `/admin/*` when `--admin-token` is set) |
| `--admin-token` | Bearer token enabling live dynamic group management API (`/admin/groups`, `/admin/reload`, client kick; also reads `SIRANG_ADMIN_TOKEN`) |
| `--jwt-secret` | HS256 secret enabling stateless JWT registration and dynamic per-tenant host provisioning (also reads `SIRANG_JWT_SECRET`) |
| `--connect-password` | Optional password; remote challenges locals with `AUTH_REQUIRED` on connect (also reads `SIRANG_CONNECT_PASSWORD`) |
| `--trust-proxy` | Repeatable IP or CIDR (e.g. `127.0.0.1`, `10.0.0.0/8`) trusted to supply `X-Forwarded-Host` / `X-Forwarded-For` |
| `--max-connections` | Max concurrent public HTTP connections (default `4096`) |
| `--max-clients-per-group` | Max active tunnel clients per group (default `64`) |
| `--max-streams` | Max concurrent QUIC streams per client (default `1024`) |
| `--request-timeout` | Upstream HTTP response header timeout in seconds (default `60`) |
| `--shutdown-timeout` | Graceful in-flight request drain timeout in seconds on `SIGINT`/`SIGTERM` (default `15`) |
| `--insecure-cert-server` | Opt-in dev flag to serve TLS cert over plain TCP on QUIC port + 1 (disabled by default) |

#### Connect password (optional)

Reverse remotes can require a password from every local before the tunnel is established
(legacy TCP mode and group HTTP mode):

```bash
# Remote challenges connecting locals
sirang reverse remote -k key.pem -c cert.pem --connect-password s3cret ...

# Local must supply the same password
sirang reverse local -r host:4433 -l 127.0.0.1:3000 --connect-password s3cret
# group mode:
sirang reverse local -r host:4433 -l 127.0.0.1:3000 --group localhost --connect-password s3cret
```

Flow (length-prefixed control frames):

- When configured: remote sends `AUTH_REQUIRED` → local replies `AUTH <password>` → remote sends `AUTH_OK` (or `AUTH_ERR <reason>`) → `CONNECTED <addr>` / `REGISTER` handshake continues.
- When not configured: remote sends `AUTH_OK` → `CONNECTED <addr>` / `REGISTER` handshake continues immediately (locals passing an unused `--connect-password` do not deadlock).

This is separate from group **basic/bearer** registration auth (`--user` / `--password` / `--token`).

#### HTTP framing, protocols & observability (remote)

In group HTTP mode the remote uses **hyper** on both edges:

- **HTTP/1.1 + HTTP/2 (`h2c`) auto-detect** on the public edge (handling HTTP/2 `:authority` routing and translating cleanly onto HTTP/1.1 QUIC tunnel streams)
- **WebSockets & HTTP Upgrades (`101 Switching Protocols`)** spliced end-to-end over dedicated QUIC streams
- **SSE (`text/event-stream`) & large/chunked bodies** streamed zero-copy without buffering; small bodies (`<= 256 KiB`) use a fast inline `Content-Length` path
- **Dynamic routing & stateless JWT auth:** hot-reload `--groups` YAML on `SIGHUP` or `POST /admin/reload`, manage groups live via Bearer-authenticated `/admin/groups` (`GET`/`PUT`/`DELETE`) and `/admin/groups/{name}/clients` (`DELETE`), or issue HS256 JWTs (`--jwt-secret`) carrying `{group, hosts, exp}` for zero-restart multi-tenant provisioning
- Hop-by-hop headers stripped; `Via: 1.1 sirang`, `X-Request-Id`, `X-Forwarded-For`, and `X-Forwarded-Proto` managed safely (`X-Forwarded-Host` is only trusted from `--trust-proxy` peers)
- Slowloris header-read timeout, upstream request timeout (`504`), per-IP auth failure rate limiting, and `SIGINT`/`SIGTERM` graceful draining
- Structured logs (`--log-format text|json`, env `SIRANG_LOG_FORMAT`): method, URI, host, group, status, bytes, `req_id`, latency

With `--management 127.0.0.1:9090` the remote exposes Prometheus text metrics, liveness, and readiness checks:

```bash
curl http://127.0.0.1:9090/metrics
curl http://127.0.0.1:9090/healthz
curl http://127.0.0.1:9090/health
curl http://127.0.0.1:9090/readyz
```

Metrics include registrations, active clients, proxy request counts by host/group/status (with cardinality caps & unknown-host bucketing), in-flight requests (`sirang_proxy_requests_inflight`), readiness (`sirang_ready`), Prometheus latency histograms (`sirang_proxy_request_duration_seconds_bucket` / `_sum` / `_count`), QUIC accepts, and framing/proxy errors.

| Local flags | Description |
|-------------|-------------|
| `--remote` / `-r` | Remote sirang instance as `host:port` (required; DNS names supported) |
| `--local` / `-l` | Local TCP/HTTP address to tunnel (default `127.0.0.1:8080`) |
| `--group` | Tunnel group to join (enables registration + HTTP proxy to `--local`) |
| `--user` / `--password` | Basic auth for registration (requires both flags and `--group`; conflicts with `--token`; `--password` also reads `SIRANG_PASSWORD`) |
| `--token` | Bearer token for registration (requires `--group`; conflicts with `--user`/`--password`; also reads `SIRANG_TOKEN`) |
| `--http` / `-H` | Parse HTTP on streams and print requests to stdout (legacy HTTP mode, or verbose request printing in group mode) |
| `--connect-password` | Password to send when remote challenges on connect (also reads `SIRANG_CONNECT_PASSWORD`) |
| `--ca-cert` | Path to a PEM CA/server certificate to trust (defaults to the host OS root CA store) |
| `--insecure-fetch-cert` | Opt-in dev flag to fetch and cache the remote cert from `QUIC port + 1` under `~/.sirang/certs/` |
| `--no-reconnect` | Exit instead of automatically reconnecting on transient disconnects |
| `--max-streams` | Max concurrent QUIC streams (default `1024`) |

Locals verify the remote's TLS certificate against the **host OS root CA store** by default (for public CA / Let's Encrypt deployments), or against `--ca-cert <PATH>` for private/self-signed certs. The legacy plain-TCP auto-download (`QUIC port + 1`) is disabled by default and requires opting in on both sides (`--insecure-cert-server` on remote, `--insecure-fetch-cert` on local). Locals automatically reconnect with exponential backoff on transient disconnects and respond to control-stream `PING`/`PONG` keepalives.

## Tunnel options

Both `forward` and `reverse` accept these **global** flags anywhere on the command line (before or after subcommands):

| Flag | Description |
|------|-------------|
| `--debug` / `-d` | Enable debug/trace logging |
| `--log-format` | Output format: `text` (default) or `json` (also reads `SIRANG_LOG_FORMAT`) |
| `--buffersize` / `-b` | Copy buffer size in bytes for raw TCP tunnels (must be > 0; default 128 KiB; ignored in HTTP mode) |

```bash
sirang forward --debug local -r tunnel.example.com:4433
sirang forward local -r tunnel.example.com:4433 --debug
sirang reverse -b 65536 remote -k key.pem -c cert.pem
```

## Feature comparison with reverst (local parity)

| Feature | reverst | sirang |
|---------|---------|--------|
| Reverse HTTP over QUIC | yes (HTTP/3) | yes (HTTP/1 over QUIC streams) |
| Tunnel groups | yes | yes |
| Host / X-Forwarded-Host routing | yes | yes |
| Round-robin multi-client LB | yes | yes |
| Basic / bearer registration auth | yes | yes |
| Groups YAML | yes | yes |
| Forward TCP tunnel | — | yes |
| Auto cert download for clients | — | yes |
| DNS for remote hostnames | yes (TLS SNI) | yes |
| Management metrics (`/metrics`) | yes | yes (Prometheus text) |
| External / k8s auth | yes | not implemented |

## Development

```bash
cargo test
```

Test certificates (`test_cert.pem` / `test_key.pem`) are self-signed for `localhost` / `127.0.0.1`.

## Progress

- [x] Forward and reverse tunnels
- [x] Debug logging
- [x] Testing
- [x] Automatic certificate download for local clients
- [x] DNS resolution for remote hosts
- [x] Multiple local clients per remote instance
- [x] HTTP mode (hyper) on reverse local
- [x] Reverst-style tunnel groups, host routing, and load balancing
