# nulvey-inbound-smtp

Zero-dependency, zero-disk streaming ESMTP ingress daemon written in pure Node.js (`node:net`, `node:tls`, `node:crypto`, `node:fs`, `node:http`).

Built for **Nulvey** as an auditable inbound mail boundary — designed to survive a 1 GB RAM single-node server without persisting message bodies to disk.

## Security guarantees

- **Zero disk queues & raw buffer zeroing:** Message bodies stream strictly in RAM, are capped globally (`MAX_GLOBAL_BUFFER_BYTES`, returning `452` backpressure under load), and raw MIME `Buffer`s are overwritten with `Buffer.fill(0)` after forwarding *(decoded header strings are immutable in V8 and left to GC)*.
- **SMTP smuggling defense:** Strict RFC 5321 `\r\n` command framing and `\r\n.\r\n` `DATA` termination only — bare LF/CR/null framing is rejected so messages cannot split or truncate early.
- **STARTTLS pipelining protection:** Rejects plaintext commands pipelined alongside `STARTTLS` and clears/resets pre-TLS buffers immediately upon TLS 1.2/1.3 upgrade (`tlsEpoch` guard + live certificate auto-reload).
- **Header spoofing defense:** Strips untrusted sender-supplied `Authentication-Results` headers before forwarding upstream.
- **Fail-closed anti-open-relay:** Validates `RCPT TO` domains against either a static allowlist (`ALLOWED_DOMAINS`) or a signed domain-check endpoint (`DOMAIN_CHECK_URL`) with TTL caching — denies unknown domains by default.
- **Signed forwarding & retries:** Forwards dot-unstuffed raw MIME over HTTPS with `HMAC-SHA256` signatures (`X-Nulvey-Inbound-Secret` + timestamped digest), returning `451` on persistent upstream failure.
- **Bounded surface & safe logging:** Per-IP and global connection caps, concurrent `DATA` limits, loop-guard hop caps (`Received` header count), strict timeouts, and metadata-only structured logs (never bodies, subjects, full PII, or secrets).
- **Localhost-only health endpoint:** `/healthz` binds to `127.0.0.1` by default (`HEALTH_HOST`).

## Quick start

```bash
# Run tests (no network required)
node --test server.test.mjs

# Run in production
NODE_ENV=production \
SMTP_HOSTNAME=mx.yourdomain.com \
INBOUND_URL=https://your-app.example.com/v1/inbound \
INBOUND_WEBHOOK_SIGNING_SECRET="$(openssl rand -hex 32)" \
ALLOWED_DOMAINS="yourdomain.com" \
TLS_CERT_PATH=/etc/letsencrypt/live/mx.yourdomain.com/fullchain.pem \
TLS_KEY_PATH=/etc/letsencrypt/live/mx.yourdomain.com/privkey.pem \
node server.mjs
```

In `NODE_ENV=production`, `INBOUND_WEBHOOK_SIGNING_SECRET` is mandatory (fails closed on startup if missing).

## Key environment variables

> The table below lists safe reference defaults for single-node deployments; production instances tune connection, concurrency, and buffer caps via environment variables.

| Variable | Default | Purpose |
| --- | --- | --- |
| `SMTP_BIND_HOST` / `SMTP_PORT` | `0.0.0.0` / `25` | Public SMTP listener |
| `SMTP_HOSTNAME` | `mx.nulvey.nexatools.in` | EHLO banner hostname |
| `HEALTH_HOST` / `HEALTH_PORT` | `127.0.0.1` / `8085` | Localhost-only health metrics endpoint (`0` disables) |
| `TLS_CERT_PATH` / `TLS_KEY_PATH` | — | PEM certificate & `0600` private key for `STARTTLS` |
| `INBOUND_URL` | `https://nulvey-api.nexatools.in/v1/inbound` | Upstream HTTPS webhook receiver |
| `INBOUND_WEBHOOK_SIGNING_SECRET` | — | Required in production; signs raw MIME forwards |
| `DOMAIN_CHECK_URL` | — | Optional signed endpoint to verify accepted `RCPT TO` domains |
| `ALLOWED_DOMAINS` | — | Static comma/space-separated domain allowlist |
| `MAX_CONNECTIONS` / `MAX_PER_IP` | `32` / `4` | Global and per-IP connection caps |
| `MAX_CONCURRENT_DATA` | `4` | Concurrent `DATA` stream ceiling |
| `MAX_MESSAGE_BYTES` | `26214400` (25 MB) | Per-message size cap |
| `MAX_GLOBAL_BUFFER_BYTES` | `134217728` (128 MB) | Aggregate in-flight RAM cap (`452` backpressure) |

## Systemd provisioning

See [`provision.sh`](./provision.sh) for a hardened Ubuntu deployment reference (dedicated service user, `systemd` sandboxing, UFW rules allowing `25/tcp` only).

## Links

- GitHub: https://github.com/nulvey/inbound-smtp
- Nulvey: https://nulvey.nexatools.in
- Documentation: https://nulvey.nexatools.in/docs/receiving
- TypeScript SDK: [`nulvey`](https://github.com/nulvey/sdk)
- MCP server: [`@nulvey/mcp`](https://github.com/nulvey/mcp)
- Support: support@nulvey.nexatools.in

## License

MIT
