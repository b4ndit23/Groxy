[![ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/J3J41UVIX7)
# Groxy

A small HTTP proxy written in Go, meant to be run locally and used from your browser: you point the browser at Groxy, and Groxy shows you (and lets you filter) what your traffic does.

## Two modes

- **Forward proxy** (default, no `-t`): handles plain HTTP requests and HTTPS tunnels (`CONNECT host:port`). For HTTPS the browser does the TLS handshake with the server through the tunnel — Groxy only sees the hostname, never the page, and needs no certificates.
- **Reverse proxy** (`-t <url>`): forwards every request to one fixed target. Useful to put one front door on a local service.

## Build and run

```bash
go build -o groxy .
./groxy                          # forward proxy on 127.0.0.1:8080
./groxy -t http://localhost:3000 # reverse proxy to a target
```

Point your browser or a client at it:

```bash
curl -x http://127.0.0.1:8080 http://example.com/
curl -x http://127.0.0.1:8080 https://example.com/
```

## Flags

| flag | default | meaning |
|---|---|---|
| `-listen` | `127.0.0.1:8080` | address to listen on |
| `-t` | — | reverse-proxy target URL (http or https); empty means forward proxy |
| `-timeout` | `30s` | upstream response-header timeout, also the CONNECT dial timeout |
| `-H` | — | extra header added to outgoing requests, `"Name: value"` |
| `-auth-method` | `none` | `none`, `token`, or `basic` |
| `-auth-tokens` | — | comma-separated bearer tokens (token auth) |
| `-auth-username` / `-auth-password` | — | credentials (basic auth) |
| `-log-level` | `info` | `debug`, `info`, `warn`, `error` |
| `-dashboard` | `127.0.0.1:8081` | dashboard listen address; empty disables the dashboard |
| `-settings` | user config dir | settings JSON path; empty = `<os.UserConfigDir()>/groxy/settings.json`; `off` = in-memory only |

Auth fails closed: an unknown method or missing credentials abort startup instead of letting requests through. Both `Authorization` and `Proxy-Authorization` are accepted; `basic` sends `Proxy-Authenticate: Basic realm="groxy"` on 407 so browsers prompt for the password. At `debug` level, header values for `Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie` are redacted from logs. Query strings are never logged either (they routinely carry session tokens): a URL with a query shows up as `?[redacted]`.

## Dashboard

By default Groxy starts a small dashboard on `http://127.0.0.1:8081/` (one port above the proxy). Open it in a browser:

- **TRAFFIC** — live request log streamed over the event feed: time, kind (HTTP or HTTPS), method, host, path, status, duration, bytes. HTTPS rows are blind `CONNECT` tunnels — host, bytes and time only, PATH shows `encrypted`; each tunnel gets its row the moment it opens, the HOST cell is tagged `LIVE` while the tunnel is open (its age and bytes refresh every 2 s), and the row is finalized when it closes. Tiles split bytes into **DOWNLOADED ↓** (delivered to the browser) and **UPLOADED ↑** (sent by the browser) and include the live bytes of open tunnels, so both keep moving during a stream. Filter by host/path, kind or status class. The proxy only logs what actually reaches it: a page served from the browser cache sends nothing, and revisiting a host inside an already-open HTTPS tunnel reuses that tunnel's single row — neither is distinguishable without decrypting TLS.
- **TUNNELS** — HTTPS tunnels: currently open ones with live download rate, open time, sent and received totals. Below them **RECENT HTTPS TRANSFERS** lists HTTPS transfers biggest-download-first (start time, duration, downloaded, average speed); open tunnels are marked LIVE and keep counting up — a video shows up as a fast RATE while playing and a large row that is still growing.
- **RULES** — block host patterns (`*.doubleclick.net`-style globs), a User-Agent override, pause/resume the proxy, clear the log. The UA picker offers the 13 browser presets the old Groxy rotated (plus Custom… and Passthrough).
- **SYSTEM** — read-only view of the running config.

What the dashboard sees: HTTPS bodies are never decrypted — for HTTPS you get the host, byte counts and how long the connection stayed open, never the URL, headers, cookies or content. Plain HTTP shows the path (without query string), status and timing. Neither headers nor query strings are recorded.

Security model: binds `127.0.0.1` only, refuses foreign `Host`/`Origin` headers, and every API call needs a per-process random token injected into the served page (another local page cannot read it). Settings (block rules, UA override, paused flag) persist in `settings.json`, written atomically with mode `0600`.

Disable with `-dashboard ""`, move it with `-dashboard 127.0.0.1:8082`, keep settings in memory with `-settings off`.

## Run as a service

`scripts/systemd/groxy.service` is a systemd **user** unit that runs `~/.local/bin/groxy` with the default flags, starts at login and restarts on failure. Install the binary and the unit, then enable it:

```bash
go build -o ~/.local/bin/groxy .
install -Dm0644 scripts/systemd/groxy.service ~/.config/systemd/user/groxy.service
systemctl --user daemon-reload
systemctl --user enable --now groxy
```

Check it: `systemctl --user status groxy`, `journalctl --user -u groxy -f`. Restart after rebuilding the binary with `systemctl --user restart groxy`.

## What Groxy does not do

- It does not decrypt HTTPS. Reaching into page content needs an intercepting proxy with a local CA; that is a separate opt-in feature, not the default.
- It does not make you anonymous. A proxy on your own laptop sees your traffic but changes nothing about your IP or fingerprint. For that you need an upstream hop (Tor, a VPN, a VPS) — upstream chaining is on the list.

## Layout

- `main.go` — flags and wiring
- `proxy/` — forward proxy (HTTP + CONNECT) and reverse-proxy mode
- `auth/` — `none` / `token` / `basic` authenticators
- `logger/` — leveled logger with header and query redaction
- `telemetry/` — in-memory request log, counters and active-tunnel tracking
- `policy/` — runtime settings (block rules, UA override, pause), atomic JSON persistence
- `dashboard/` — localhost dashboard server and its embedded HTML/CSS/JS UI
- `servers/` — listener and graceful shutdown
- `scripts/systemd/groxy.service` — systemd user unit for running it as a service

## Tests

```bash
go test ./...
```

## Ideas on the list

Upstream chaining (HTTP/SOCKS5), opt-in TLS interception, an obfuscated Groxy-to-Groxy tunnel, and a "free press" clean-reading mode that strips cookie walls from news sites.

## Contributing

Fork, branch, pull request.
