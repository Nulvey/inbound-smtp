#!/usr/bin/env node
// ============================================================================
// NULVEY ZERO-DISK STREAMING ESMTP INGRESS (mx.nulvey.nexatools.in)
// Zero third-party dependencies — pure Node.js (node:net, node:tls, node:crypto,
// node:fs, node:http). Designed to survive a 1 GB RAM single-node server:
//   - Hard connection caps (global + per-IP) & sliding-window rate limits
//   - Bounded concurrent DATA streams & global RAM buffer ceiling (452 backpressure)
//   - Zero disk queues, zero email body persistence, Buffer.fill(0) in finally
//   - Opportunistic modern STARTTLS (TLS 1.2/1.3) with live cert auto-reload
//   - Anti-open-relay RCPT TO domain allowlist (signed lookup + TTL cache + fail-closed)
//   - HMAC-SHA256 signed forwarding to /v1/inbound with retries (451 on persistent failure)
//   - Loop guard (Received hop count cap), dot-unstuffing, strict timeouts, graceful shutdown
//   - Localhost-only /healthz metrics endpoint (never exposed on public interface)
// ============================================================================

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import tls from 'node:tls';
import { pathToFileURL } from 'node:url';

function envInt(env, key, fallback, min, max) {
  const raw = env[key];
  if (raw === undefined || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(n)));
}

function envList(env, key) {
  return new Set(
    String(env[key] || '')
      .split(/[\s,;]+/)
      .map((s) => s.trim().toLowerCase().replace(/\.$/, ''))
      .filter(Boolean)
  );
}

export function loadConfig(env = process.env) {
  const hostname = String(env.SMTP_HOSTNAME || 'mx.nulvey.nexatools.in')
    .trim()
    .toLowerCase();
  const inboundUrl = String(env.INBOUND_URL || 'https://nulvey-api.nexatools.in/v1/inbound').trim();
  const inboundSecret = String(env.INBOUND_WEBHOOK_SIGNING_SECRET || '').trim();
  const domainCheckUrl = String(env.DOMAIN_CHECK_URL || '').trim();
  const staticAllowedDomains = envList(env, 'ALLOWED_DOMAINS');
  const allowAllDomains = String(env.ALLOW_ALL_DOMAINS || '').toLowerCase() === 'true';

  return {
    bindHost: String(env.SMTP_BIND_HOST || '0.0.0.0').trim(),
    port: envInt(env, 'SMTP_PORT', 25, 1, 65535),
    hostname,
    healthHost: String(env.HEALTH_HOST || '127.0.0.1').trim(),
    healthPort: envInt(env, 'HEALTH_PORT', 8085, 0, 65535),
    tlsCertPath: String(env.TLS_CERT_PATH || '').trim(),
    tlsKeyPath: String(env.TLS_KEY_PATH || '').trim(),
    inboundUrl,
    inboundSecret,
    domainCheckUrl,
    staticAllowedDomains,
    allowAllDomains,
    maxConnections: envInt(env, 'MAX_CONNECTIONS', 32, 1, 512),
    maxPerIp: envInt(env, 'MAX_PER_IP', 4, 1, 64),
    maxConcurrentData: envInt(env, 'MAX_CONCURRENT_DATA', 4, 1, 32),
    maxMessageBytes: envInt(env, 'MAX_MESSAGE_BYTES', 25 * 1024 * 1024, 1024, 50 * 1024 * 1024),
    maxGlobalBufferBytes: envInt(
      env,
      'MAX_GLOBAL_BUFFER_BYTES',
      128 * 1024 * 1024,
      64 * 1024,
      512 * 1024 * 1024
    ),
    maxRecipients: envInt(env, 'MAX_RECIPIENTS', 20, 1, 100),
    maxLineLength: envInt(env, 'MAX_LINE_LENGTH', 16 * 1024, 1024, 64 * 1024),
    maxReceivedHops: envInt(env, 'MAX_RECEIVED_HOPS', 25, 5, 100),
    maxMsgsPerIpPerMin: envInt(env, 'MAX_MSGS_PER_IP_PER_MIN', 20, 1, 1000),
    maxInvalidCmdsPerSession: envInt(env, 'MAX_INVALID_CMDS_PER_SESSION', 8, 1, 50),
    cmdTimeoutMs: envInt(env, 'CMD_TIMEOUT_MS', 30_000, 1000, 300_000),
    dataIdleTimeoutMs: envInt(env, 'DATA_IDLE_TIMEOUT_MS', 120_000, 2000, 300_000),
    sessionTimeoutMs: envInt(env, 'SESSION_TIMEOUT_MS', 300_000, 5000, 900_000),
    forwardTimeoutMs: envInt(env, 'FORWARD_TIMEOUT_MS', 12_000, 1000, 60_000),
    domainCheckTimeoutMs: envInt(env, 'DOMAIN_CHECK_TIMEOUT_MS', 4_000, 500, 15_000),
    forwardMaxAttempts: envInt(env, 'FORWARD_MAX_ATTEMPTS', 3, 1, 5),
    forwardBackoffMs: envInt(env, 'FORWARD_BACKOFF_MS', 500, 10, 10_000),
    domainAllowTtlMs: envInt(env, 'DOMAIN_ALLOW_TTL_MS', 5 * 60_000, 1000, 3_600_000),
    domainDenyTtlMs: envInt(env, 'DOMAIN_DENY_TTL_MS', 60_000, 1000, 600_000),
    shutdownGraceMs: envInt(env, 'SHUTDOWN_GRACE_MS', 25_000, 500, 60_000),
  };
}

export function normalizeIp(raw) {
  const s = String(raw || '').trim();
  return s.startsWith('::ffff:') ? s.slice(7) : s || 'unknown';
}

export function extractAngleAddress(raw) {
  const s = String(raw || '').trim();
  if (!s || /[\x00-\x1f\x7f]/.test(s)) return null;
  let candidate;
  if (s.startsWith('<')) {
    const closeIdx = s.indexOf('>');
    if (closeIdx < 1) return null;
    candidate = s.slice(1, closeIdx);
    const trailing = s.slice(closeIdx + 1);
    if (trailing && !/^\s+[A-Za-z0-9-]+(?:=[^\s<>]*)?(?:\s+[A-Za-z0-9-]+(?:=[^\s<>]*)?)*$/.test(trailing)) {
      return null;
    }
    if (/[<>\s]/.test(candidate)) return null;
  } else {
    const parts = s.split(/\s+/);
    candidate = parts[0];
    if (parts.length > 1 && !parts.slice(1).every((p) => /^[A-Za-z0-9-]+(?:=[^\s<>]*)?$/.test(p))) {
      return null;
    }
  }
  if (candidate === '') return ''; // RFC 5321 null reverse-path <> for bounces
  if (candidate.length > 320 || /[^\x21-\x7E]/.test(candidate)) return null;
  const atIdx = candidate.lastIndexOf('@');
  if (atIdx <= 0 || atIdx === candidate.length - 1 || candidate.indexOf('@') !== atIdx) return null;
  const domain = candidate.slice(atIdx + 1).toLowerCase().replace(/\.$/, '');
  if (
    !domain ||
    !domain.includes('.') ||
    domain.includes('..') ||
    /[^a-z0-9.-]/.test(domain) ||
    domain.startsWith('.') ||
    domain.startsWith('-') ||
    domain.endsWith('-')
  ) {
    return null;
  }
  const labels = domain.split('.');
  if (labels.some((l) => !l || l.length > 63 || l.startsWith('-') || l.endsWith('-'))) {
    return null;
  }
  return `${candidate.slice(0, atIdx)}@${domain}`;
}

export function stripUntrustedAuthResultsHeader(rawBuf) {
  let headerEnd = -1;
  let sepLen = 0;
  const crlfcrlf = rawBuf.indexOf('\r\n\r\n');
  if (crlfcrlf !== -1) {
    headerEnd = crlfcrlf;
    sepLen = 4;
  } else {
    return rawBuf;
  }
  const headText = rawBuf.subarray(0, headerEnd).toString('latin1');
  if (!/^authentication-results\s*:/im.test(headText)) {
    return rawBuf;
  }
  const lines = headText.split('\r\n');
  const keptLines = [];
  let skipping = false;
  for (const line of lines) {
    if (skipping && (line.startsWith(' ') || line.startsWith('\t'))) {
      continue;
    }
    if (/^authentication-results\s*:/i.test(line)) {
      skipping = true;
      continue;
    }
    skipping = false;
    keptLines.push(line);
  }
  const newHead = Buffer.from(keptLines.join('\r\n'), 'latin1');
  return Buffer.concat([newHead, rawBuf.subarray(headerEnd, headerEnd + sepLen), rawBuf.subarray(headerEnd + sepLen)]);
}

export function getDomain(address) {
  const idx = String(address || '').lastIndexOf('@');
  if (idx < 0) return '';
  return address.slice(idx + 1).toLowerCase().replace(/\.$/, '');
}

export function parseMailFromSize(raw) {
  const m = String(raw || '').match(/\bSIZE=(\d{1,12})\b/i);
  if (!m) return null;
  const n = Number(m[1]);
  return Number.isFinite(n) && n >= 0 ? n : null;
}

export function countReceivedHops(rawBuf) {
  const limit = Math.min(rawBuf.length, 65_536);
  const head = rawBuf.subarray(0, limit).toString('latin1');
  const headerEnd = head.search(/\r?\n\r?\n/);
  const headers = headerEnd >= 0 ? head.slice(0, headerEnd) : head;
  const matches = headers.match(/^received:/gim);
  return matches ? matches.length : 0;
}

export function extractHeaderValue(rawBuf, headerName) {
  const limit = Math.min(rawBuf.length, 65_536);
  const head = rawBuf.subarray(0, limit).toString('utf8');
  const headerEnd = head.search(/\r?\n\r?\n/);
  const headers = headerEnd >= 0 ? head.slice(0, headerEnd) : head;
  const unfolded = headers.replace(/\r?\n[ \t]+/g, ' ');
  const target = headerName.toLowerCase();
  for (const line of unfolded.split(/\r?\n/)) {
    const colon = line.indexOf(':');
    if (colon <= 0) continue;
    if (line.slice(0, colon).trim().toLowerCase() === target) {
      return line.slice(colon + 1).trim();
    }
  }
  return '';
}

export function signRawMime(rawBuf, secret, unixSeconds = Math.floor(Date.now() / 1000)) {
  const v1 = crypto
    .createHmac('sha256', secret)
    .update(`${unixSeconds}.`, 'utf8')
    .update(rawBuf)
    .digest('hex');
  return {
    timestamp: String(unixSeconds),
    signature: v1,
    combinedHeader: `t=${unixSeconds},v1=${v1}`,
  };
}

class SlidingWindowLimiter {
  constructor(maxEntries = 10_000) {
    this.maxEntries = maxEntries;
    this.buckets = new Map();
  }

  allow(key, limit, windowMs, now = Date.now()) {
    const prev = this.buckets.get(key);
    let arr = prev ? prev.filter((ts) => now - ts < windowMs) : [];
    if (arr.length >= limit) {
      this.buckets.set(key, arr);
      return false;
    }
    arr.push(now);
    if (!prev && this.buckets.size >= this.maxEntries) {
      const oldestKey = this.buckets.keys().next().value;
      if (oldestKey !== undefined) this.buckets.delete(oldestKey);
    }
    this.buckets.set(key, arr);
    return true;
  }

  prune(windowMs, now = Date.now()) {
    for (const [key, arr] of this.buckets.entries()) {
      const kept = arr.filter((ts) => now - ts < windowMs);
      if (kept.length === 0) this.buckets.delete(key);
      else if (kept.length !== arr.length) this.buckets.set(key, kept);
    }
  }
}

class TlsReloader {
  constructor(certPath, keyPath, logger) {
    this.certPath = certPath;
    this.keyPath = keyPath;
    this.logger = logger;
    this.secureContext = null;
    this.lastCertMtime = -1;
    this.lastKeyMtime = -1;
    this.notAfterIso = null;
    this.refresh();
  }

  hasTls() {
    return Boolean(this.secureContext);
  }

  refresh() {
    if (!this.certPath || !this.keyPath) return false;
    try {
      const certStat = fs.statSync(this.certPath);
      const keyStat = fs.statSync(this.keyPath);
      if (
        this.secureContext &&
        certStat.mtimeMs === this.lastCertMtime &&
        keyStat.mtimeMs === this.lastKeyMtime
      ) {
        return true;
      }
      const cert = fs.readFileSync(this.certPath);
      const key = fs.readFileSync(this.keyPath);
      this.secureContext = tls.createSecureContext({
        cert,
        key,
        minVersion: 'TLSv1.2',
      });
      this.lastCertMtime = certStat.mtimeMs;
      this.lastKeyMtime = keyStat.mtimeMs;
      try {
        const x509 = new crypto.X509Certificate(cert);
        this.notAfterIso = new Date(x509.validTo).toISOString();
      } catch {
        this.notAfterIso = null;
      }
      this.logger({ event: 'tls_loaded', validTo: this.notAfterIso });
      return true;
    } catch {
      if (!this.secureContext) {
        this.logger({ event: 'tls_unavailable', error: 'tls_load_failed' });
      }
      return Boolean(this.secureContext);
    }
  }

  getSecureContext() {
    return this.secureContext;
  }
}

class DomainAllowlist {
  constructor(cfg) {
    this.cfg = cfg;
    this.cache = new Map();
    this.maxCacheEntries = 5_000;
  }

  async check(domain) {
    const clean = String(domain || '').trim().toLowerCase().replace(/\.$/, '');
    if (!clean) return 'deny';
    if (this.cfg.allowAllDomains) return 'allow';
    if (this.cfg.staticAllowedDomains.has(clean)) return 'allow';
    if (!this.cfg.domainCheckUrl || !this.cfg.inboundSecret) return 'deny';

    const now = Date.now();
    const cached = this.cache.get(clean);
    if (cached && cached.expiresAt > now) {
      return cached.result;
    }

    try {
      const sep = this.cfg.domainCheckUrl.includes('?') ? '&' : '?';
      const url = `${this.cfg.domainCheckUrl}${sep}domain=${encodeURIComponent(clean)}`;
      const res = await fetch(url, {
        method: 'GET',
        redirect: 'error',
        headers: {
          'X-Nulvey-Inbound-Secret': this.cfg.inboundSecret,
          'User-Agent': 'Nulvey-SMTP-Ingress/1.0',
        },
        signal: AbortSignal.timeout(this.cfg.domainCheckTimeoutMs),
      });
      if (!res.ok) {
        return 'tempfail';
      }
      const data = await res.json().catch(() => null);
      if (!data || typeof data.allowed !== 'boolean') {
        return 'tempfail';
      }
      const result = data.allowed ? 'allow' : 'deny';
      if (this.cache.size >= this.maxCacheEntries) {
        const firstKey = this.cache.keys().next().value;
        if (firstKey !== undefined) this.cache.delete(firstKey);
      }
      this.cache.set(clean, {
        result,
        expiresAt: now + (data.allowed ? this.cfg.domainAllowTtlMs : this.cfg.domainDenyTtlMs),
      });
      return result;
    } catch {
      return 'tempfail';
    }
  }
}

export function createSmtpIngressServer(configInput = loadConfig()) {
  const cfg = configInput;
  const startedAtMs = Date.now();
  const logger = (entry) => {
    // Never log message bodies, subjects, full sender/recipient PII, or secrets.
    process.stdout.write(JSON.stringify({ ts: new Date().toISOString(), ...entry }) + '\n');
  };

  if (!cfg.inboundSecret && process.env.NODE_ENV === 'production') {
    throw new Error('INBOUND_WEBHOOK_SIGNING_SECRET is required in production.');
  }

  const tlsReloader = new TlsReloader(cfg.tlsCertPath, cfg.tlsKeyPath, logger);
  const domainAllowlist = new DomainAllowlist(cfg);
  const msgLimiter = new SlidingWindowLimiter();
  const ipConnections = new Map();
  const activeSockets = new Set();

  let activeConnections = 0;
  let activeDataStreams = 0;
  let globalBufferBytes = 0;
  let shuttingDown = false;
  let inFlightHandlers = 0;

  const metrics = {
    accepted: 0,
    forwarded: 0,
    rejectedPolicy: 0,
    rejectedSize: 0,
    rejectedRate: 0,
    tempFailed: 0,
    tlsUpgrades: 0,
    loopBlocked: 0,
  };

  const maintenanceTimer = setInterval(() => {
    tlsReloader.refresh();
    msgLimiter.prune(60_000);
  }, 60_000);
  maintenanceTimer.unref?.();

  async function forwardMimeToNulvey({ rawBuf, envelopeFrom, recipients, emailId, remoteIp }) {
    const receivedAt = new Date().toISOString();
    const subject = (extractHeaderValue(rawBuf, 'subject') || '(No subject)').slice(0, 512);
    const headerFrom = extractHeaderValue(rawBuf, 'from') || envelopeFrom || 'unknown@invalid';
    const recipientDomains = Array.from(new Set(recipients.map(getDomain).filter(Boolean)));
    let lastStatus = 0;
    let lastError = '';

    const sanitizedBuf = stripUntrustedAuthResultsHeader(rawBuf);
    try {
      for (let attempt = 1; attempt <= cfg.forwardMaxAttempts; attempt++) {
        const signed = cfg.inboundSecret ? signRawMime(sanitizedBuf, cfg.inboundSecret) : null;
        const headers = {
          'Content-Type': 'message/rfc822',
          'User-Agent': 'Nulvey-SMTP-Ingress/1.0',
          'X-Nulvey-Inbound-Id': emailId,
          'X-Nulvey-Inbound-Received-At': receivedAt,
          'X-Nulvey-Inbound-Header-Encoding': 'uri',
          'X-Nulvey-Inbound-From': encodeURIComponent(headerFrom),
          'X-Nulvey-Inbound-Envelope-From': encodeURIComponent(envelopeFrom || ''),
          'X-Nulvey-Inbound-To': encodeURIComponent(recipients.join(', ')),
          'X-Nulvey-Inbound-Subject': encodeURIComponent(subject),
          'X-Nulvey-Inbound-Source': encodeURIComponent('nulvey-smtp-ingress'),
        };
        if (signed) {
          headers['X-Nulvey-Inbound-Secret'] = cfg.inboundSecret;
          headers['X-Nulvey-Signature'] = signed.combinedHeader;
          headers['X-Signature'] = signed.signature;
          headers['X-Timestamp'] = signed.timestamp;
        }

        try {
          const res = await fetch(cfg.inboundUrl, {
            method: 'POST',
            redirect: 'error',
            headers,
            body: sanitizedBuf,
            signal: AbortSignal.timeout(cfg.forwardTimeoutMs),
          });
          lastStatus = res.status;
          if (res.ok) {
            metrics.forwarded += 1;
            return { ok: true, status: res.status, attempts: attempt, domains: recipientDomains };
          }
          // Retry only transient errors (408, 429, 5xx)
          if (res.status < 500 && res.status !== 408 && res.status !== 429) {
            lastError = `upstream_http_${res.status}`;
            return { ok: false, permanent: res.status === 413, status: res.status, error: lastError };
          }
          lastError = `upstream_http_${res.status}`;
        } catch (err) {
          lastError = err?.name === 'TimeoutError' ? 'upstream_timeout' : 'upstream_network_error';
        }

        if (attempt < cfg.forwardMaxAttempts) {
          const waitMs = cfg.forwardBackoffMs * Math.pow(2.5, attempt - 1);
          await new Promise((r) => setTimeout(r, waitMs));
        }
      }

      logger({
        event: 'forward_failed',
        emailId,
        ip: remoteIp,
        domains: recipientDomains,
        bytes: sanitizedBuf.length,
        lastStatus,
        error: lastError,
      });
      return { ok: false, permanent: false, status: lastStatus, error: lastError };
    } finally {
      if (sanitizedBuf !== rawBuf) sanitizedBuf.fill(0);
    }
  }

  function handleConnection(initialSocket) {
    const remoteIp = normalizeIp(initialSocket.remoteAddress);
    const currentIpCount = ipConnections.get(remoteIp) || 0;

    if (shuttingDown) {
      initialSocket.end(`421 4.3.2 ${cfg.hostname} shutting down, please try again later\r\n`);
      return;
    }
    if (activeConnections >= cfg.maxConnections) {
      metrics.rejectedRate += 1;
      initialSocket.end(`421 4.7.0 ${cfg.hostname} too many connections, try again later\r\n`);
      return;
    }
    if (currentIpCount >= cfg.maxPerIp) {
      metrics.rejectedRate += 1;
      initialSocket.end(`421 4.7.0 ${cfg.hostname} too many connections from your IP\r\n`);
      return;
    }

    activeConnections += 1;
    ipConnections.set(remoteIp, currentIpCount + 1);
    activeSockets.add(initialSocket);

    let socket = initialSocket;
    let isTls = false;
    let tlsEpoch = 0;
    let closed = false;
    let heloSeen = false;
    let mailFrom = null;
    let recipients = [];
    let invalidCmdCount = 0;
    let inDataMode = false;
    let dataInContinuationLine = false;
    let dataStreamAcquired = false;
    let dataChunks = [];
    let dataBytes = 0;
    let dataLineBuf = Buffer.alloc(0);
    let dataRejectCode = null;
    let cmdBuffer = Buffer.alloc(0);
    let pendingCmdCount = 0;
    let cmdQueue = Promise.resolve();

    const sessionTimer = setTimeout(() => {
      safeEnd('421 4.4.2 Session time limit exceeded\r\n');
    }, cfg.sessionTimeoutMs);
    sessionTimer.unref?.();

    const releaseDataBuffer = () => {
      if (dataChunks.length > 0) {
        for (const chunk of dataChunks) {
          globalBufferBytes = Math.max(0, globalBufferBytes - chunk.length);
          chunk.fill(0);
        }
        dataChunks = [];
      }
      if (dataLineBuf.length > 0) {
        dataLineBuf.fill(0);
        dataLineBuf = Buffer.alloc(0);
      }
      dataBytes = 0;
      if (dataStreamAcquired) {
        activeDataStreams = Math.max(0, activeDataStreams - 1);
        dataStreamAcquired = false;
      }
      dataRejectCode = null;
      dataInContinuationLine = false;
      inDataMode = false;
    };

    const resetTransaction = () => {
      mailFrom = null;
      recipients = [];
      releaseDataBuffer();
    };

    const cleanup = () => {
      if (closed) return;
      closed = true;
      clearTimeout(sessionTimer);
      releaseDataBuffer();
      if (cmdBuffer.length > 0) {
        cmdBuffer.fill(0);
        cmdBuffer = Buffer.alloc(0);
      }
      activeSockets.delete(socket);
      activeSockets.delete(initialSocket);
      activeConnections = Math.max(0, activeConnections - 1);
      const nextCount = (ipConnections.get(remoteIp) || 1) - 1;
      if (nextCount <= 0) ipConnections.delete(remoteIp);
      else ipConnections.set(remoteIp, nextCount);
    };

    const writeLine = (line) => {
      if (closed || socket.destroyed) return;
      try {
        socket.write(line.endsWith('\r\n') ? line : `${line}\r\n`);
      } catch {
        // ignore write after close
      }
    };

    const safeEnd = (line) => {
      if (closed || socket.destroyed) return;
      try {
        if (line) socket.end(line.endsWith('\r\n') ? line : `${line}\r\n`);
        else socket.end();
      } catch {
        socket.destroy();
      }
    };

    const attachSocketListeners = (sock) => {
      sock.setTimeout(cfg.cmdTimeoutMs);
      sock.on('timeout', () => {
        safeEnd('421 4.4.2 Idle timeout\r\n');
      });
      sock.on('error', () => {
        sock.destroy();
      });
      sock.on('close', () => {
        if (sock === socket) cleanup();
      });
      sock.on('data', (chunk) => {
        if (closed || sock !== socket) return;
        if (inDataMode) {
          handleDataChunk(chunk);
          return;
        }
        cmdBuffer = Buffer.concat([cmdBuffer, chunk]);
        if (cmdBuffer.length > cfg.maxLineLength * 2) {
          cmdBuffer.fill(0);
          cmdBuffer = Buffer.alloc(0);
          safeEnd('500 5.5.2 Command line too long\r\n');
          return;
        }
        let nlIdx;
        while ((nlIdx = cmdBuffer.indexOf(0x0a)) !== -1) {
          // Strict RFC 5321 CRLF framing: reject bare LF command splitting (SMTP smuggling defense).
          if (nlIdx === 0 || cmdBuffer[nlIdx - 1] !== 0x0d) {
            cmdBuffer.fill(0);
            cmdBuffer = Buffer.alloc(0);
            safeEnd('500 5.5.2 Bare LF not permitted in SMTP commands\r\n');
            return;
          }
          const lineBuf = cmdBuffer.subarray(0, nlIdx - 1);
          if (lineBuf.includes(0x0d) || lineBuf.includes(0x00)) {
            cmdBuffer.fill(0);
            cmdBuffer = Buffer.alloc(0);
            safeEnd('500 5.5.2 Control characters not permitted in SMTP commands\r\n');
            return;
          }
          cmdBuffer = Buffer.from(cmdBuffer.subarray(nlIdx + 1));
          const line = lineBuf.toString('latin1');
          if (line.length > cfg.maxLineLength) {
            safeEnd('500 5.5.2 Command line too long\r\n');
            return;
          }
          const queuedEpoch = tlsEpoch;
          pendingCmdCount += 1;
          cmdQueue = cmdQueue
            .then(() => {
              pendingCmdCount = Math.max(0, pendingCmdCount - 1);
              if (queuedEpoch !== tlsEpoch) return;
              return processCommand(line);
            })
            .catch(() => {
              safeEnd('451 4.3.0 Internal server error\r\n');
            });
          // Never eagerly enqueue commands received after STARTTLS in the same plaintext read buffer.
          if (/^STARTTLS\s*$/i.test(line)) {
            if (cmdBuffer.length > 0) {
              cmdBuffer.fill(0);
              cmdBuffer = Buffer.alloc(0);
              safeEnd('501 5.5.2 Pipelining not permitted with STARTTLS\r\n');
            }
            return;
          }
        }
      });
    };

    const appendDataLine = (rawLineBuf) => {
      if (dataRejectCode) return;
      // RFC 5321 dot-unstuffing
      const lineBuf =
        rawLineBuf.length > 0 && rawLineBuf[0] === 0x2e ? rawLineBuf.subarray(1) : rawLineBuf;
      const withCrlfLen = lineBuf.length + 2;
      if (dataBytes + withCrlfLen > cfg.maxMessageBytes) {
        dataRejectCode = `552 5.3.4 Message size exceeds maximum ${Math.round(cfg.maxMessageBytes / (1024 * 1024))} MB limit`;
        metrics.rejectedSize += 1;
        return;
      }
      if (globalBufferBytes + withCrlfLen > cfg.maxGlobalBufferBytes) {
        dataRejectCode = '452 4.3.1 Insufficient system storage, please retry later';
        metrics.tempFailed += 1;
        return;
      }
      const stored = Buffer.allocUnsafe(withCrlfLen);
      lineBuf.copy(stored, 0);
      stored[lineBuf.length] = 0x0d;
      stored[lineBuf.length + 1] = 0x0a;
      dataChunks.push(stored);
      dataBytes += withCrlfLen;
      globalBufferBytes += withCrlfLen;
    };

    const finishData = async () => {
      inDataMode = false;
      socket.setTimeout(cfg.cmdTimeoutMs);
      const rejectMsg = dataRejectCode;
      const txFrom = mailFrom;
      const txRecipients = [...recipients];

      if (rejectMsg) {
        resetTransaction();
        writeLine(rejectMsg);
        return;
      }
      if (!msgLimiter.allow(remoteIp, cfg.maxMsgsPerIpPerMin, 60_000)) {
        metrics.rejectedRate += 1;
        resetTransaction();
        writeLine('450 4.7.1 Too many messages from your IP, try again shortly');
        return;
      }

      const rawMimeBuf = Buffer.concat(dataChunks, dataBytes);
      // Free streaming chunks right away (rawMimeBuf holds the single contiguous copy for forwarding).
      releaseDataBuffer();
      const emailId = `inb_${crypto.randomBytes(8).toString('hex')}`;
      const started = Date.now();
      inFlightHandlers += 1;
      try {
        const hops = countReceivedHops(rawMimeBuf);
        if (hops > cfg.maxReceivedHops) {
          metrics.loopBlocked += 1;
          logger({ event: 'loop_blocked', ip: remoteIp, hops, bytes: rawMimeBuf.length });
          mailFrom = null;
          recipients = [];
          writeLine('554 5.4.6 Too many Received hops (mail loop detected)');
          return;
        }
        if (rawMimeBuf.length === 0) {
          mailFrom = null;
          recipients = [];
          writeLine('550 5.6.0 Empty message rejected');
          return;
        }

        metrics.accepted += 1;
        const result = await forwardMimeToNulvey({
          rawBuf: rawMimeBuf,
          envelopeFrom: txFrom || '',
          recipients: txRecipients,
          emailId,
          remoteIp,
        });
        mailFrom = null;
        recipients = [];
        if (result.ok) {
          logger({
            event: 'message_forwarded',
            emailId,
            ip: remoteIp,
            domains: result.domains,
            rcptCount: txRecipients.length,
            bytes: rawMimeBuf.length,
            tls: isTls,
            attempts: result.attempts,
            ms: Date.now() - started,
          });
          writeLine(`250 2.0.0 OK queued as ${emailId}`);
        } else if (result.permanent) {
          metrics.rejectedSize += 1;
          writeLine('552 5.3.4 Message rejected by upstream policy or size limit');
        } else {
          metrics.tempFailed += 1;
          writeLine('451 4.4.1 Temporary upstream problem, please retry later');
        }
      } finally {
        rawMimeBuf.fill(0);
        inFlightHandlers = Math.max(0, inFlightHandlers - 1);
      }
    };

    const handleDataChunk = (chunk) => {
      let combined = dataLineBuf.length > 0 ? Buffer.concat([dataLineBuf, chunk]) : chunk;
      let start = 0;
      while (true) {
        // Strict RFC 5321 CRLF framing: ONLY \r\n.\r\n ends DATA (prevents bare \n.\n / \r.\r smuggling).
        const crlfIdx = combined.indexOf('\r\n', start);
        if (crlfIdx === -1) break;
        const lineBuf = combined.subarray(start, crlfIdx);
        start = crlfIdx + 2;
        if (!dataInContinuationLine && lineBuf.length === 1 && lineBuf[0] === 0x2e) {
          if (dataLineBuf.length > 0) {
            dataLineBuf.fill(0);
            dataLineBuf = Buffer.alloc(0);
          }
          const queuedEpoch = tlsEpoch;
          cmdQueue = cmdQueue
            .then(() => {
              if (queuedEpoch !== tlsEpoch) return;
              return finishData();
            })
            .catch(() => {
              safeEnd('451 4.3.0 Internal server error\r\n');
            });
          if (start < combined.length) {
            cmdBuffer = Buffer.concat([cmdBuffer, combined.subarray(start)]);
          }
          return;
        }
        // Reject/neutralize bare CR or LF inside DATA lines so downstream MTAs cannot smuggle commands.
        if (lineBuf.includes(0x0a) || lineBuf.includes(0x0d)) {
          dataRejectCode = '554 5.6.0 Bare CR or LF not permitted in message data';
          metrics.rejectedPolicy += 1;
        }
        dataInContinuationLine = false;
        appendDataLine(lineBuf);
      }
      const leftover = combined.subarray(start);
      if (leftover.length > cfg.maxLineLength * 4 && !dataRejectCode) {
        // Long base64 lines without CRLF still append safely, keeping continuation state so next chunk cannot fake ".\r\n".
        dataInContinuationLine = true;
        appendDataLine(leftover);
        dataLineBuf = Buffer.alloc(0);
      } else {
        dataLineBuf = Buffer.from(leftover);
      }
    };

    const processCommand = async (rawLine) => {
      if (closed || inDataMode) return;
      if (!rawLine) {
        writeLine('500 5.5.2 Empty command');
        return;
      }
      const spaceIdx = rawLine.indexOf(' ');
      const cmd = (spaceIdx >= 0 ? rawLine.slice(0, spaceIdx) : rawLine).toUpperCase();
      const arg = spaceIdx >= 0 ? rawLine.slice(spaceIdx + 1).trim() : '';

      const bumpInvalid = (reply) => {
        invalidCmdCount += 1;
        if (invalidCmdCount >= cfg.maxInvalidCmdsPerSession) {
          safeEnd('421 4.7.0 Too many invalid commands, closing connection\r\n');
          return;
        }
        writeLine(reply);
      };

      switch (cmd) {
        case 'EHLO': {
          heloSeen = true;
          resetTransaction();
          const caps = [
            `250-${cfg.hostname}`,
            `250-SIZE ${cfg.maxMessageBytes}`,
            '250-8BITMIME',
            '250-ENHANCEDSTATUSCODES',
            '250-PIPELINING',
          ];
          if (!isTls && tlsReloader.hasTls()) {
            caps.push('250-STARTTLS');
          }
          caps.push('250 HELP');
          writeLine(caps.join('\r\n'));
          return;
        }
        case 'HELO': {
          heloSeen = true;
          resetTransaction();
          writeLine(`250 ${cfg.hostname}`);
          return;
        }
        case 'NOOP':
          writeLine('250 2.0.0 OK');
          return;
        case 'HELP':
          writeLine('214 2.0.0 Supported: EHLO HELO STARTTLS MAIL RCPT DATA RSET NOOP QUIT');
          return;
        case 'RSET':
          resetTransaction();
          writeLine('250 2.0.0 Reset OK');
          return;
        case 'QUIT':
          safeEnd(`221 2.0.0 ${cfg.hostname} closing transmission channel\r\n`);
          return;
        case 'STARTTLS': {
          if (isTls) {
            bumpInvalid('503 5.5.1 TLS already active');
            return;
          }
          if (!tlsReloader.hasTls()) {
            writeLine('454 4.7.0 TLS not available');
            return;
          }
          if (cmdBuffer.length > 0 || pendingCmdCount > 0) {
            cmdBuffer.fill(0);
            cmdBuffer = Buffer.alloc(0);
            safeEnd('501 5.5.2 Pipelining not permitted with STARTTLS\r\n');
            return;
          }
          tlsEpoch += 1;
          writeLine('220 2.0.0 Ready to start TLS');
          initialSocket.removeAllListeners('data');
          initialSocket.removeAllListeners('timeout');
          initialSocket.removeAllListeners('close');
          initialSocket.removeAllListeners('error');
          const tlsSocket = new tls.TLSSocket(initialSocket, {
            isServer: true,
            secureContext: tlsReloader.getSecureContext(),
            handshakeTimeout: 30_000,
          });
          activeSockets.delete(initialSocket);
          activeSockets.add(tlsSocket);
          socket = tlsSocket;
          isTls = true;
          heloSeen = false;
          resetTransaction();
          if (cmdBuffer.length > 0) cmdBuffer.fill(0);
          cmdBuffer = Buffer.alloc(0);
          metrics.tlsUpgrades += 1;
          attachSocketListeners(tlsSocket);
          return;
        }
        case 'MAIL': {
          if (!heloSeen) {
            bumpInvalid('503 5.5.1 Send EHLO/HELO first');
            return;
          }
          if (mailFrom !== null) {
            bumpInvalid('503 5.5.1 Nested MAIL command');
            return;
          }
          const m = arg.match(/^FROM:\s*(.*)$/i);
          if (!m) {
            bumpInvalid('501 5.5.4 Syntax: MAIL FROM:<address>');
            return;
          }
          const declaredSize = parseMailFromSize(m[1]);
          if (declaredSize !== null && declaredSize > cfg.maxMessageBytes) {
            metrics.rejectedSize += 1;
            writeLine(`552 5.3.4 Message size exceeds maximum ${Math.round(cfg.maxMessageBytes / (1024 * 1024))} MB limit`);
            return;
          }
          const parsedFrom = extractAngleAddress(m[1]);
          if (parsedFrom === null) {
            bumpInvalid('501 5.1.7 Bad sender address syntax');
            return;
          }
          mailFrom = parsedFrom;
          recipients = [];
          writeLine('250 2.1.0 OK');
          return;
        }
        case 'RCPT': {
          if (mailFrom === null) {
            bumpInvalid('503 5.5.1 Send MAIL FROM first');
            return;
          }
          const m = arg.match(/^TO:\s*(.*)$/i);
          if (!m) {
            bumpInvalid('501 5.5.4 Syntax: RCPT TO:<address>');
            return;
          }
          const parsedTo = extractAngleAddress(m[1]);
          if (!parsedTo) {
            bumpInvalid('501 5.1.3 Bad recipient address syntax');
            return;
          }
          if (recipients.length >= cfg.maxRecipients) {
            metrics.rejectedRate += 1;
            writeLine('452 4.5.3 Too many recipients');
            return;
          }
          const domain = getDomain(parsedTo);
          const checkResult = await domainAllowlist.check(domain);
          if (checkResult === 'tempfail') {
            metrics.tempFailed += 1;
            writeLine('450 4.2.1 Unable to verify recipient domain right now, retry later');
            return;
          }
          if (checkResult !== 'allow') {
            metrics.rejectedPolicy += 1;
            logger({ event: 'rcpt_rejected', ip: remoteIp, domain });
            writeLine('550 5.1.1 Relay access denied');
            return;
          }
          if (!recipients.includes(parsedTo.toLowerCase())) {
            recipients.push(parsedTo.toLowerCase());
          }
          writeLine('250 2.1.5 OK');
          return;
        }
        case 'DATA': {
          if (recipients.length === 0) {
            bumpInvalid('503 5.5.1 Need RCPT TO before DATA');
            return;
          }
          if (activeDataStreams >= cfg.maxConcurrentData) {
            metrics.tempFailed += 1;
            writeLine('452 4.3.1 Server busy, please retry later');
            return;
          }
          if (!msgLimiter.allow(remoteIp, cfg.maxMsgsPerIpPerMin, 60_000)) {
            metrics.rejectedRate += 1;
            writeLine('450 4.7.1 Too many messages from your IP, try again shortly');
            return;
          }
          dataStreamAcquired = true;
          activeDataStreams += 1;
          inDataMode = true;
          dataInContinuationLine = false;
          dataChunks = [];
          dataBytes = 0;
          dataLineBuf = Buffer.alloc(0);
          dataRejectCode = null;
          socket.setTimeout(cfg.dataIdleTimeoutMs);
          writeLine('354 End data with <CR><LF>.<CR><LF>');
          return;
        }
        default:
          bumpInvalid('502 5.5.2 Command not recognized');
      }
    };

    attachSocketListeners(initialSocket);
    writeLine(`220 ${cfg.hostname} ESMTP Nulvey Ingress Ready\r\n`);
  }

  const smtpServer = net.createServer(handleConnection);
  let healthServer = null;

  if (cfg.healthPort > 0) {
    healthServer = http.createServer((req, res) => {
      if (req.url === '/healthz') {
        const mem = process.memoryUsage();
        const body = JSON.stringify({
          ok: !shuttingDown,
          hostname: cfg.hostname,
          uptimeSec: Math.floor((Date.now() - startedAtMs) / 1000),
          tlsActive: tlsReloader.hasTls(),
          tlsValidTo: tlsReloader.notAfterIso,
          activeConnections,
          activeDataStreams,
          globalBufferBytes,
          rssMb: Math.round((mem.rss / (1024 * 1024)) * 10) / 10,
          metrics,
        });
        res.writeHead(shuttingDown ? 503 : 200, { 'Content-Type': 'application/json' });
        res.end(body);
        return;
      }
      res.writeHead(404);
      res.end('not found');
    });
  }

  const closeGracefully = async () => {
    shuttingDown = true;
    clearInterval(maintenanceTimer);
    await new Promise((resolve) => smtpServer.close(() => resolve()));
    const deadline = Date.now() + cfg.shutdownGraceMs;
    while (inFlightHandlers > 0 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 100));
    }
    for (const sock of activeSockets) {
      try {
        sock.end(`421 4.3.2 ${cfg.hostname} restarting\r\n`);
        sock.destroy();
      } catch {}
    }
    if (healthServer) {
      await new Promise((resolve) => healthServer.close(() => resolve()));
    }
  };

  return {
    smtpServer,
    healthServer,
    metrics,
    listen: async () => {
      await new Promise((resolve, reject) => {
        smtpServer.once('error', reject);
        smtpServer.listen(cfg.port, cfg.bindHost, () => {
          smtpServer.off('error', reject);
          resolve();
        });
      });
      if (healthServer) {
        await new Promise((resolve, reject) => {
          healthServer.once('error', reject);
          healthServer.listen(cfg.healthPort, cfg.healthHost, () => {
            healthServer.off('error', reject);
            resolve();
          });
        });
      }
      logger({
        event: 'smtp_ingress_started',
        bind: `${cfg.bindHost}:${smtpServer.address().port}`,
        healthPort: healthServer ? healthServer.address().port : 0,
        hostname: cfg.hostname,
        tlsActive: tlsReloader.hasTls(),
      });
    },
    closeGracefully,
  };
}

const isMain =
  process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMain) {
  const app = createSmtpIngressServer(loadConfig(process.env));
  const onStop = () => {
    void app.closeGracefully().finally(() => process.exit(0));
  };
  process.on('SIGTERM', onStop);
  process.on('SIGINT', onStop);
  await app.listen();
}
