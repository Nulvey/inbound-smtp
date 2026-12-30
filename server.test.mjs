import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { createSmtpIngressServer, loadConfig, signRawMime } from './server.mjs';

// Pure-Node self-signed ECDSA P-256 certificate generator (no openssl CLI required)
function derLen(len) {
  if (len < 0x80) return Buffer.from([len]);
  if (len < 0x100) return Buffer.from([0x81, len]);
  return Buffer.from([0x82, (len >> 8) & 0xff, len & 0xff]);
}
function derTag(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}
const derSeq = (...items) => derTag(0x30, Buffer.concat(items));
const derSet = (...items) => derTag(0x31, Buffer.concat(items));
function derOid(nums) {
  const bytes = [nums[0] * 40 + nums[1]];
  for (let i = 2; i < nums.length; i += 1) {
    let v = nums[i];
    const parts = [v & 0x7f];
    v >>= 7;
    while (v > 0) {
      parts.unshift((v & 0x7f) | 0x80);
      v >>= 7;
    }
    bytes.push(...parts);
  }
  return derTag(0x06, Buffer.from(bytes));
}
const derInt = (buf) => derTag(0x02, buf[0] & 0x80 ? Buffer.concat([Buffer.from([0x00]), buf]) : buf);
const derBitString = (buf) => derTag(0x03, Buffer.concat([Buffer.from([0x00]), buf]));
function derUtcTime(date) {
  const s =
    String(date.getUTCFullYear()).slice(-2) +
    String(date.getUTCMonth() + 1).padStart(2, '0') +
    String(date.getUTCDate()).padStart(2, '0') +
    String(date.getUTCHours()).padStart(2, '0') +
    String(date.getUTCMinutes()).padStart(2, '0') +
    String(date.getUTCSeconds()).padStart(2, '0') +
    'Z';
  return derTag(0x17, Buffer.from(s, 'ascii'));
}
function generateSelfSignedCert() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
  const keyPem = privateKey.export({ format: 'pem', type: 'pkcs8' });
  const sigAlg = derSeq(derOid([1, 2, 840, 10045, 4, 3, 2]));
  const name = derSeq(derSet(derSeq(derOid([2, 5, 4, 3]), derTag(0x0c, Buffer.from('mx.local.test', 'utf8')))));
  const now = Date.now();
  const validity = derSeq(derUtcTime(new Date(now - 60_000)), derUtcTime(new Date(now + 86_400_000)));
  const tbs = derSeq(derTag(0xa0, derInt(Buffer.from([0x02]))), derInt(crypto.randomBytes(8)), sigAlg, name, validity, name, spkiDer);
  const certDer = derSeq(tbs, sigAlg, derBitString(crypto.sign('sha256', tbs, privateKey)));
  const b64 = certDer.toString('base64').match(/.{1,64}/g).join('\n');
  return { certPem: `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`, keyPem };
}

function openSmtpClient(socket) {
  let buffer = '';
  const waiters = [];

  const onData = (chunk) => {
    buffer += chunk.toString('latin1');
    while (waiters.length > 0) {
      const idx = buffer.indexOf('\r\n');
      if (idx === -1) break;
      const line = buffer.slice(0, idx);
      buffer = buffer.slice(idx + 2);
      const { resolve } = waiters.shift();
      resolve(line);
    }
  };
  socket.on('data', onData);

  const readLine = () =>
    new Promise((resolve, reject) => {
      const idx = buffer.indexOf('\r\n');
      if (idx !== -1) {
        const line = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 2);
        return resolve(line);
      }
      const timer = setTimeout(() => reject(new Error('SMTP read timeout')), 5000);
      waiters.push({
        resolve: (l) => {
          clearTimeout(timer);
          resolve(l);
        },
      });
    });

  const readReply = async () => {
    const lines = [];
    while (true) {
      const line = await readLine();
      lines.push(line);
      if (/^\d{3} /.test(line)) return lines.join('\n');
    }
  };

  const send = async (cmd) => {
    socket.write(`${cmd}\r\n`);
    return await readReply();
  };

  return {
    socket,
    readReply,
    send,
    detach: () => socket.off('data', onData),
    close: () => socket.destroy(),
  };
}

async function createMockUpstream(secret, opts = {}) {
  const received = [];
  let failNextCount = opts.failNextCount ?? 0;
  let alwaysFail = Boolean(opts.alwaysFail);

  const server = http.createServer((req, res) => {
    if (req.url?.startsWith('/internal/inbound-domains/check')) {
      const u = new URL(req.url, 'http://127.0.0.1');
      const dom = u.searchParams.get('domain') || '';
      const validSecret = req.headers['x-nulvey-inbound-secret'] === secret;
      res.writeHead(validSecret ? 200 : 401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: validSecret, domain: dom, allowed: dom === 'in-test.example' }));
      return;
    }
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBuf = Buffer.concat(chunks);
      if (alwaysFail) {
        res.writeHead(502);
        res.end('bad gateway');
        return;
      }
      if (failNextCount > 0) {
        failNextCount -= 1;
        res.writeHead(503);
        res.end('retry me');
        return;
      }
      const sigHeader = String(req.headers['x-nulvey-signature'] || '');
      const tsMatch = sigHeader.match(/t=(\d+)/);
      const v1Match = sigHeader.match(/v1=([a-f0-9]+)/);
      assert.ok(tsMatch && v1Match, 'Expected valid HMAC signature header');
      const expected = signRawMime(rawBuf, secret, Number(tsMatch[1]));
      assert.equal(v1Match[1], expected.signature);
      received.push({ headers: req.headers, raw: rawBuf.toString('utf8') });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
  });

  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return {
    server,
    port: server.address().port,
    received,
    setAlwaysFail: (v) => { alwaysFail = v; },
    close: () => new Promise((r) => server.close(() => r())),
  };
}

test('delivers dot-unstuffed raw MIME with HMAC-SHA256, retries 5xx, rejects relay/oversize, enforces loop guard & conn caps', async () => {
  const secret = 'test_smtp_hmac_secret_2026';
  const upstream = await createMockUpstream(secret, { failNextCount: 1 });
  const cfg = loadConfig({
    SMTP_BIND_HOST: '127.0.0.1',
    SMTP_PORT: '0',
    HEALTH_HOST: '127.0.0.1',
    HEALTH_PORT: '0',
    SMTP_HOSTNAME: 'mx.test.example',
    INBOUND_URL: `http://127.0.0.1:${upstream.port}/v1/inbound`,
    DOMAIN_CHECK_URL: `http://127.0.0.1:${upstream.port}/internal/inbound-domains/check`,
    INBOUND_WEBHOOK_SIGNING_SECRET: secret,
    MAX_MESSAGE_BYTES: '4096',
    MAX_PER_IP: '2',
    MAX_CONCURRENT_DATA: '2',
    FORWARD_BACKOFF_MS: '20',
    FORWARD_MAX_ATTEMPTS: '3',
  });

  const ingress = createSmtpIngressServer(cfg);
  await ingress.listen();
  const smtpPort = ingress.smtpServer.address().port;

  try {
    const c1 = openSmtpClient(net.createConnection({ host: '127.0.0.1', port: smtpPort }));
    assert.match(await c1.readReply(), /^220 /);
    assert.match(await c1.send('EHLO sender.example'), /^250-/);
    assert.match(await c1.send('MAIL FROM:<alice@sender.example>'), /^250 /);
    assert.match(await c1.send('RCPT TO:<evil@open-relay.example>'), /^550 5\.1\.1/);
    assert.match(await c1.send('RCPT TO:<inbox@in-test.example>'), /^250 /);
    assert.match(await c1.send('DATA'), /^354 /);
    c1.socket.write(
      'From: Alice <alice@sender.example>\r\n' +
        'To: inbox@in-test.example\r\n' +
        'Subject: Hello Inbound\r\n\r\n' +
        'Line one\r\n..dot-stuffed line\r\n.\r\n'
    );
    assert.match(await c1.readReply(), /^250 2\.0\.0 OK/);
    assert.equal(upstream.received.length, 1);
    assert.ok(upstream.received[0].raw.includes('\r\n.dot-stuffed line\r\n'));
    assert.equal(
      decodeURIComponent(String(upstream.received[0].headers['x-nulvey-inbound-to'])),
      'inbox@in-test.example'
    );

    assert.match(await c1.send('MAIL FROM:<a@b.example> SIZE=99999'), /^552 5\.3\.4/);

    // Persistent upstream failure -> 451 temporary failure (never silently drops)
    upstream.setAlwaysFail(true);
    assert.match(await c1.send('MAIL FROM:<alice@sender.example>'), /^250 /);
    assert.match(await c1.send('RCPT TO:<inbox@in-test.example>'), /^250 /);
    assert.match(await c1.send('DATA'), /^354 /);
    c1.socket.write('Subject: Retry Test\r\n\r\nbody\r\n.\r\n');
    assert.match(await c1.readReply(), /^451 4\.4\.1/);

    // Loop guard rejects >25 Received hops
    upstream.setAlwaysFail(false);
    assert.match(await c1.send('MAIL FROM:<alice@sender.example>'), /^250 /);
    assert.match(await c1.send('RCPT TO:<inbox@in-test.example>'), /^250 /);
    assert.match(await c1.send('DATA'), /^354 /);
    const loopHeaders = Array.from({ length: 28 }, (_, i) => `Received: hop-${i}\r\n`).join('');
    c1.socket.write(`${loopHeaders}Subject: Loop\r\n\r\nloop\r\n.\r\n`);
    assert.match(await c1.readReply(), /^554 5\.4\.6/);

    // Per-IP connection limit enforced (max 2)
    const c2 = openSmtpClient(net.createConnection({ host: '127.0.0.1', port: smtpPort }));
    assert.match(await c2.readReply(), /^220 /);
    const c3 = openSmtpClient(net.createConnection({ host: '127.0.0.1', port: smtpPort }));
    assert.match(await c3.readReply(), /^421 4\.7\.0/);

    c1.close();
    c2.close();
    c3.close();
  } finally {
    await ingress.closeGracefully();
    await upstream.close();
  }
});

test('strips forged Authentication-Results headers before forwarding upstream', async () => {
  const secret = 'test_strip_auth_results_secret';
  const upstream = await createMockUpstream(secret);
  const cfg = loadConfig({
    SMTP_BIND_HOST: '127.0.0.1',
    SMTP_PORT: '0',
    HEALTH_PORT: '0',
    SMTP_HOSTNAME: 'mx.test.example',
    INBOUND_URL: `http://127.0.0.1:${upstream.port}/v1/inbound`,
    ALLOWED_DOMAINS: 'in-test.example',
    INBOUND_WEBHOOK_SIGNING_SECRET: secret,
    MAX_MESSAGE_BYTES: '4096',
  });
  const ingress = createSmtpIngressServer(cfg);
  await ingress.listen();
  const smtpPort = ingress.smtpServer.address().port;

  try {
    const c = openSmtpClient(net.createConnection({ host: '127.0.0.1', port: smtpPort }));
    assert.match(await c.readReply(), /^220 /);
    assert.match(await c.send('EHLO attacker.example'), /^250-/);
    assert.match(await c.send('MAIL FROM:<spoof@attacker.example>'), /^250 /);
    assert.match(await c.send('RCPT TO:<inbox@in-test.example>'), /^250 /);
    assert.match(await c.send('DATA'), /^354 /);
    c.socket.write(
      'Authentication-Results: amazonses.com;\r\n' +
        ' dkim=pass header.d=amazonses.com;\r\n' +
        ' spf=pass smtp.mailfrom=amazonses.com\r\n' +
        'From: spoof@attacker.example\r\n' +
        'To: inbox@in-test.example\r\n' +
        'Subject: Forged Notice\r\n\r\n' +
        'Body\r\n.\r\n'
    );
    assert.match(await c.readReply(), /^250 2\.0\.0 OK/);
    assert.equal(upstream.received.length, 1);
    assert.doesNotMatch(upstream.received[0].raw, /^Authentication-Results:/im);
    assert.doesNotMatch(upstream.received[0].raw, /dkim=pass header\.d=amazonses\.com/i);
    c.close();
  } finally {
    await ingress.closeGracefully();
    await upstream.close();
  }
});

test('rejects bare LF SMTP smuggling commands and bare \\n.\\n DATA termination', async () => {
  const secret = 'test_smuggling_secret';
  const upstream = await createMockUpstream(secret);
  const cfg = loadConfig({
    SMTP_BIND_HOST: '127.0.0.1',
    SMTP_PORT: '0',
    HEALTH_PORT: '0',
    SMTP_HOSTNAME: 'mx.test.example',
    INBOUND_URL: `http://127.0.0.1:${upstream.port}/v1/inbound`,
    ALLOWED_DOMAINS: 'in-test.example',
    INBOUND_WEBHOOK_SIGNING_SECRET: secret,
    MAX_MESSAGE_BYTES: '4096',
  });
  const ingress = createSmtpIngressServer(cfg);
  await ingress.listen();
  const smtpPort = ingress.smtpServer.address().port;

  try {
    // Bare LF command line rejected
    const c1 = openSmtpClient(net.createConnection({ host: '127.0.0.1', port: smtpPort }));
    assert.match(await c1.readReply(), /^220 /);
    c1.socket.write('EHLO sender.example\n');
    const bareLfReply = await c1.readReply();
    assert.match(bareLfReply, /^500 /);
    c1.close();

    // Bare \n.\n inside DATA does NOT terminate message prematurely
    const c2 = openSmtpClient(net.createConnection({ host: '127.0.0.1', port: smtpPort }));
    assert.match(await c2.readReply(), /^220 /);
    assert.match(await c2.send('EHLO sender.example'), /^250-/);
    assert.match(await c2.send('MAIL FROM:<alice@sender.example>'), /^250 /);
    assert.match(await c2.send('RCPT TO:<inbox@in-test.example>'), /^250 /);
    assert.match(await c2.send('DATA'), /^354 /);
    c2.socket.write('Subject: Smuggle\r\n\r\npart1\n.\npart2\r\n.\r\n');
    const reply = await c2.readReply();
    assert.match(reply, /^500 |^554 /);
    assert.equal(upstream.received.length, 0);
    c2.close();
  } finally {
    await ingress.closeGracefully();
    await upstream.close();
  }
});

test('rejects malformed MAIL FROM syntax with trailing args, double-@, or control chars', async () => {
  const secret = 'test_mail_from_secret';
  const upstream = await createMockUpstream(secret);
  const cfg = loadConfig({
    SMTP_BIND_HOST: '127.0.0.1',
    SMTP_PORT: '0',
    HEALTH_PORT: '0',
    SMTP_HOSTNAME: 'mx.test.example',
    INBOUND_URL: `http://127.0.0.1:${upstream.port}/v1/inbound`,
    ALLOWED_DOMAINS: 'in-test.example',
    INBOUND_WEBHOOK_SIGNING_SECRET: secret,
  });
  const ingress = createSmtpIngressServer(cfg);
  await ingress.listen();
  const smtpPort = ingress.smtpServer.address().port;

  try {
    const c = openSmtpClient(net.createConnection({ host: '127.0.0.1', port: smtpPort }));
    assert.match(await c.readReply(), /^220 /);
    assert.match(await c.send('EHLO sender.example'), /^250-/);
    assert.match(await c.send('MAIL FROM:<a@b@c.example>'), /^501 |^553 /);
    assert.match(await c.send('MAIL FROM:<a@b.example> bad;arg'), /^501 |^553 /);
    assert.match(await c.send('MAIL FROM:<a@b.example> <extra@c.example>'), /^501 |^553 /);
    assert.match(await c.send('MAIL FROM:<a@b..example>'), /^501 |^553 /);
    c.close();
  } finally {
    await ingress.closeGracefully();
    await upstream.close();
  }
});

test('rejects starting production server without INBOUND_WEBHOOK_SIGNING_SECRET', () => {
  const prevEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = 'production';
  try {
    const cfg = loadConfig({
      SMTP_BIND_HOST: '127.0.0.1',
      SMTP_PORT: '0',
      HEALTH_PORT: '0',
      ALLOWED_DOMAINS: 'in-test.example',
      INBOUND_WEBHOOK_SIGNING_SECRET: '',
    });
    assert.throws(
      () => createSmtpIngressServer(cfg),
      /INBOUND_WEBHOOK_SIGNING_SECRET is required in production/
    );
  } finally {
    if (prevEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevEnv;
  }
});

test('exposes localhost healthz metrics without leaking secrets', async () => {
  const secret = 'super_secret_never_leak_health';
  const upstream = await createMockUpstream(secret);
  const cfg = loadConfig({
    SMTP_BIND_HOST: '127.0.0.1',
    SMTP_PORT: '0',
    HEALTH_HOST: '127.0.0.1',
    HEALTH_PORT: '0',
    SMTP_HOSTNAME: 'mx.test.example',
    INBOUND_URL: `http://127.0.0.1:${upstream.port}/v1/inbound`,
    ALLOWED_DOMAINS: 'in-test.example',
    INBOUND_WEBHOOK_SIGNING_SECRET: secret,
  });
  const ingress = createSmtpIngressServer(cfg);
  await ingress.listen();

  try {
    const hPort = ingress.healthServer?.address()?.port;
    if (hPort) {
      const body = await new Promise((resolve, reject) => {
        http.get(`http://127.0.0.1:${hPort}/healthz`, (res) => {
          assert.equal(res.statusCode, 200);
          let out = '';
          res.on('data', (d) => { out += d; });
          res.on('end', () => resolve(out));
        }).on('error', reject);
      });
      assert.equal(body.includes(secret), false);
      const parsed = JSON.parse(body);
      assert.equal(parsed.ok, true);
    }
  } finally {
    await ingress.closeGracefully();
    await upstream.close();
  }
});

test('rejects STARTTLS pipelining and resets pre-TLS session state across TLS upgrade', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nulvey-smtp-tls-'));
  const certPath = path.join(tmpDir, 'cert.pem');
  const keyPath = path.join(tmpDir, 'key.pem');
  const { certPem, keyPem } = generateSelfSignedCert();
  fs.writeFileSync(certPath, certPem, 'utf8');
  fs.writeFileSync(keyPath, keyPem, 'utf8');

  const cfg = loadConfig({
    SMTP_BIND_HOST: '127.0.0.1',
    SMTP_PORT: '0',
    HEALTH_PORT: '0',
    SMTP_HOSTNAME: 'mx.local.test',
    TLS_CERT_PATH: certPath,
    TLS_KEY_PATH: keyPath,
    ALLOWED_DOMAINS: 'in-test.example',
    INBOUND_WEBHOOK_SIGNING_SECRET: 'test_tls_pipelining_secret',
    INBOUND_URL: 'http://127.0.0.1:1/unreachable',
  });
  const ingress = createSmtpIngressServer(cfg);
  await ingress.listen();
  const smtpPort = ingress.smtpServer.address().port;

  try {
    // 1. Plaintext command pipelined after STARTTLS must be rejected (501 5.5.2)
    const c1 = openSmtpClient(net.createConnection({ host: '127.0.0.1', port: smtpPort }));
    assert.match(await c1.readReply(), /^220 /);
    assert.match(await c1.send('EHLO peer.example'), /^250-/);
    c1.socket.write('STARTTLS\r\nNOOP\r\n');
    assert.match(await c1.readReply(), /^501 5\.5\.2/);
    c1.close();

    // 2. Clean STARTTLS must invalidate pre-TLS EHLO state until fresh EHLO inside TLS
    const c2 = openSmtpClient(net.createConnection({ host: '127.0.0.1', port: smtpPort }));
    assert.match(await c2.readReply(), /^220 /);
    assert.match(await c2.send('EHLO peer.example'), /^250-/);
    assert.match(await c2.send('STARTTLS'), /^220 2\.0\.0/);
    c2.detach();
    const tlsSock = tls.connect({ socket: c2.socket, rejectUnauthorized: false, servername: 'mx.local.test' });
    await new Promise((resolve, reject) => {
      tlsSock.once('secureConnect', resolve);
      tlsSock.once('error', reject);
    });
    const tc = openSmtpClient(tlsSock);
    assert.match(await tc.send('MAIL FROM:<a@peer.example>'), /^503 5\.5\.1/);
    assert.match(await tc.send('EHLO peer.example'), /^250-/);
    tc.close();
  } finally {
    await ingress.closeGracefully();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
