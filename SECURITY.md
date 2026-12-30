# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `nulvey-inbound-smtp`, please email **support@nulvey.nexatools.in** with reproduction steps and affected commit/version. Please do **not** publish exploit details before a fix is available.

## Threat Model & Guarantees

- **SMTP smuggling:** Rejects bare LF/CR command framing and bare `\n.\n` inside `DATA`.
- **STARTTLS injection:** Rejects pipelined commands sent with `STARTTLS` and discards pre-TLS buffered bytes upon TLS upgrade.
- **Header spoofing:** Strips untrusted inbound `Authentication-Results` headers prior to upstream forwarding.
- **Open relay:** Denies unknown `RCPT TO` domains by default unless explicitly allowlisted or approved by a signed domain-check endpoint.
- **Zero-body disk invariant:** Streams messages strictly in RAM with global buffer caps (`452` backpressure) and overwrites raw MIME `Buffer`s with `Buffer.fill(0)` after handoff *(decoded JS header strings are immutable in V8 and left to GC)*.
- **Production fail-closed:** Refuses to start when `NODE_ENV=production` without `INBOUND_WEBHOOK_SIGNING_SECRET`.
