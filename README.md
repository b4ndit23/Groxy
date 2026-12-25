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

Auth fails closed: an unknown method or missing credentials abort startup instead of letting requests through. Both `Authorization` and `Proxy-Authorization` are accepted; `basic` sends `Proxy-Authenticate: Basic realm="groxy"` on 407 so browsers prompt for the password. At `debug` level, header values for `Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie` are redacted from logs.

## What Groxy does not do

- It does not decrypt HTTPS. Reaching into page content needs an intercepting proxy with a local CA; that is a separate opt-in feature, not the default.
- It does not make you anonymous. A proxy on your own laptop sees your traffic but changes nothing about your IP or fingerprint. For that you need an upstream hop (Tor, a VPN, a VPS) — upstream chaining is on the list.

## Layout

- `main.go` — flags and wiring
- `proxy/` — forward proxy (HTTP + CONNECT) and reverse-proxy mode
- `auth/` — `none` / `token` / `basic` authenticators
- `logger/` — leveled logger with header redaction
- `servers/` — listener and graceful shutdown

## Tests

```bash
go test ./...
```

## Ideas on the list

Local dashboard (live request log, block rules, stats), upstream chaining (HTTP/SOCKS5), opt-in TLS interception, an obfuscated Groxy-to-Groxy tunnel, and a "free press" clean-reading mode that strips cookie walls from news sites.

## Contributing

Fork, branch, pull request.
