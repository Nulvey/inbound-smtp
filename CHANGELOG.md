# Changelog

All notable changes to `nulvey-inbound-smtp` are documented in this file.

## [1.0.0] - 2026-12-30

### Added
- Initial public MIT release of the zero-dependency, zero-disk streaming ESMTP ingress daemon.
- Strict RFC 5321 `\r\n` command framing and `\r\n.\r\n` `DATA` termination defenses against SMTP smuggling.
- Modern `STARTTLS` (TLS 1.2/1.3) with live certificate auto-reload, pipelining rejection, and `tlsEpoch` buffer isolation.
- Inbound `Authentication-Results` header stripping and HMAC-SHA256 signed raw MIME forwarding with retries (`451` on persistent upstream failure).
- Fail-closed anti-open-relay domain verification, connection/IP/buffer caps, loop guard (`Received` hop cap), localhost-only `/healthz` metrics, and hardened Ubuntu `provision.sh`.
- Expanded protocol-security test suite covering smuggling, header stripping, syntax validation, production fail-closed boot, and health endpoint redaction.
