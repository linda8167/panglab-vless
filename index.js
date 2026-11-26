'use strict';
/*
 * layero-vless — serverless-style VLESS proxy over WebSocket for Layero.
 *
 * A single Node.js app:
 *  - HTTP server on process.env.PORT (fallback 3000)
 *  - GET /            -> camouflage page
 *  - GET /link        -> raw vless:// link
 *  - GET /flclash.yaml-> Clash subscription YAML
 *  - WebSocket upgrade on WS_PATH (default "/") -> VLESS protocol server
 *
 * VLESS over WS follows the well-known serverless pattern (serv00 / Vercel /
 * Deno style): the first WS message carries the VLESS request header, after
 * which raw TCP payload is piped both ways. WebSocket early data sent in the
 * Sec-WebSocket-Protocol header (base64url, ed=2048 style) is supported.
 *
 * TCP CONNECT (command 1) only. UDP (command 2) and MUX (command 3) are
 * rejected by closing the connection.
 */

const http = require('http');
const net = require('net');
const { WebSocketServer } = require('ws');

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------
const PORT = parseInt(process.env.PORT || '3000', 10);
const UUID = (process.env.VLESS_UUID || '24b06b57-8f2e-4b1d-9c3a-7a5e1f0d2b44').toLowerCase();
const WS_PATH = process.env.WS_PATH || '/';
const NODE_HOST = process.env.NODE_HOST || 'APP.layero.app';
const NODE_NAME = process.env.NODE_NAME || `vless-${NODE_HOST}`;
// Subscription/link endpoints are locked behind this token (?k=...).
// Fail closed: when SUB_TOKEN is unset, /link and /flclash.yaml return 404.
const SUB_TOKEN = process.env.SUB_TOKEN || '';

const UUID_BYTES = Buffer.from(UUID.replace(/-/g, ''), 'hex');
if (UUID_BYTES.length !== 16) {
  console.error(`[fatal] VLESS_UUID is not a valid UUID: ${UUID}`);
  process.exit(1);
}

function log(...args) {
  console.log(new Date().toISOString(), ...args);
}

// ---------------------------------------------------------------------------
// Client-facing artefacts (link + Clash YAML)
// ---------------------------------------------------------------------------
function buildLink() {
  const params = new URLSearchParams({
    encryption: 'none',
    security: 'tls',
    sni: NODE_HOST,
    type: 'ws',
    host: NODE_HOST,
    path: WS_PATH,
  });
  return `vless://${UUID}@${NODE_HOST}:443?${params.toString()}#${encodeURIComponent(NODE_NAME)}`;
}

function buildClashYaml() {
  return [
    `port: 7890`,
    `socks-port: 7891`,
    `allow-lan: false`,
    `mode: rule`,
    `log-level: info`,
    `proxies:`,
    `  - name: "${NODE_NAME}"`,
    `    type: vless`,
    `    server: ${NODE_HOST}`,
    `    port: 443`,
    `    uuid: ${UUID}`,
    `    network: ws`,
    `    tls: true`,
    `    servername: ${NODE_HOST}`,
    `    client-fingerprint: chrome`,
    `    ws-opts:`,
    `      path: "${WS_PATH}"`,
    `      headers:`,
    `        Host: ${NODE_HOST}`,
    `proxy-groups:`,
    `  - name: PROXY`,
    `    type: select`,
    `    proxies:`,
    `      - "${NODE_NAME}"`,
    `rules:`,
    `  - MATCH,PROXY`,
    ``,
  ].join('\n');
}

const CAMO_PAGE = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Welcome</title></head>
<body style="font-family:system-ui,sans-serif;text-align:center;margin-top:15%">
<h1>Site under construction</h1>
<p>We are working on something new. Please check back soon.</p>
</body>
</html>
`;

// ---------------------------------------------------------------------------
// VLESS header parsing
// ---------------------------------------------------------------------------
// Header layout:
//   [0]        version
//   [1..16]    UUID (16 bytes)
//   [17]       addon length N, followed by N addon bytes (protobuf-ish)
//   [..]       command (1 = TCP, 2 = UDP, 3 = MUX)
//   [..+2]     port, big endian
//   [..]       address type (1 = IPv4, 2 = domain, 3 = IPv6)
//   [..]       address, then payload
// Returns null when more bytes are needed; throws on a malformed header.
function parseVlessHeader(buf) {
  if (buf.length < 18) return null;
  const version = buf[0];
  const uuidBytes = buf.subarray(1, 17);
  if (!uuidBytes.equals(UUID_BYTES)) {
    throw new Error('uuid mismatch');
  }
  const addonLen = buf[17];
  const cmdOffset = 18 + addonLen;
  if (buf.length < cmdOffset + 4) return null; // cmd + port(2) + atyp
  const command = buf[cmdOffset];
  const port = buf.readUInt16BE(cmdOffset + 1);
  const atyp = buf[cmdOffset + 3];
  let addrOffset = cmdOffset + 4;
  let host;
  if (atyp === 1) {
    if (buf.length < addrOffset + 4) return null;
    host = [...buf.subarray(addrOffset, addrOffset + 4)].join('.');
    addrOffset += 4;
  } else if (atyp === 2) {
    if (buf.length < addrOffset + 1) return null;
    const len = buf[addrOffset];
    if (buf.length < addrOffset + 1 + len) return null;
    host = buf.subarray(addrOffset + 1, addrOffset + 1 + len).toString('utf8');
    addrOffset += 1 + len;
  } else if (atyp === 3) {
    if (buf.length < addrOffset + 16) return null;
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(addrOffset + i).toString(16));
    host = parts.join(':');
    addrOffset += 16;
  } else {
    throw new Error(`unknown address type ${atyp}`);
  }
  return { version, command, host, port, payload: buf.subarray(addrOffset) };
}

// ---------------------------------------------------------------------------
// WebSocket -> VLESS handling
// ---------------------------------------------------------------------------
function handleVlessConnection(ws, earlyData) {
  let headerBuf = earlyData && earlyData.length ? Buffer.from(earlyData) : Buffer.alloc(0);
  let remote = null;
  let established = false;
  let closed = false;
  const pendingPayload = [];

  function cleanup() {
    if (closed) return;
    closed = true;
    if (remote) remote.destroy();
    if (ws.readyState === ws.OPEN || ws.readyState === ws.CONNECTING) ws.close();
  }

  function startPiping(header, firstPayload) {
    established = true;
    remote = net.connect({ host: header.host, port: header.port });
    remote.on('connect', () => {
      log(`[vless] tcp ${header.host}:${header.port} connected`);
      // VLESS response header: version + 0-length addons.
      ws.send(Buffer.from([header.version, 0]));
      if (firstPayload && firstPayload.length) remote.write(firstPayload);
      for (const chunk of pendingPayload) remote.write(chunk);
      pendingPayload.length = 0;
    });
    remote.on('data', (chunk) => {
      if (ws.readyState === ws.OPEN) ws.send(chunk);
    });
    remote.on('error', (err) => {
      log(`[vless] remote error ${header.host}:${header.port}: ${err.message}`);
      cleanup();
    });
    remote.on('close', cleanup);
  }

  function feed(chunk) {
    if (established) {
      if (remote && !remote.destroyed && remote.writable) remote.write(chunk);
      else pendingPayload.push(chunk);
      return;
    }
    headerBuf = headerBuf.length ? Buffer.concat([headerBuf, chunk]) : chunk;
    let header;
    try {
      header = parseVlessHeader(headerBuf);
    } catch (err) {
      log(`[vless] bad header: ${err.message}`);
      cleanup();
      return;
    }
    if (!header) return; // need more bytes
    if (header.command !== 1) {
      log(`[vless] unsupported command ${header.command}, closing`);
      cleanup();
      return;
    }
    log(`[vless] request tcp ${header.host}:${header.port}`);
    const rest = header.payload.length ? Buffer.from(header.payload) : null;
    headerBuf = Buffer.alloc(0);
    startPiping(header, rest);
  }

  if (headerBuf.length) feed(Buffer.alloc(0)); // try parsing early data at once

  ws.on('message', (data) => {
    feed(Buffer.isBuffer(data) ? data : Buffer.from(data));
  });
  ws.on('close', cleanup);
  ws.on('error', (err) => {
    log(`[vless] ws error: ${err.message}`);
    cleanup();
  });
}

// ---------------------------------------------------------------------------
// HTTP server + WS upgrade
// ---------------------------------------------------------------------------
const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (req.method === 'GET' && url.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(CAMO_PAGE);
  } else if (req.method === 'GET' && url.pathname === '/link' && SUB_TOKEN && url.searchParams.get('k') === SUB_TOKEN) {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(buildLink() + '\n');
  } else if (req.method === 'GET' && url.pathname === '/flclash.yaml' && SUB_TOKEN && url.searchParams.get('k') === SUB_TOKEN) {
    res.writeHead(200, { 'Content-Type': 'text/yaml; charset=utf-8' });
    res.end(buildClashYaml());
  } else {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('not found\n');
  }
});

const wss = new WebSocketServer({
  noServer: true,
  // Echo back the first offered subprotocol (early-data token), which
  // strict clients require to accept the handshake.
  handleProtocols: (protocols) => (protocols && protocols.length ? protocols[0] : false),
});

server.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname !== WS_PATH) {
    socket.destroy();
    return;
  }
  // Early data: clients (ed=2048 style) put the first chunk, base64url-encoded,
  // into the Sec-WebSocket-Protocol header. Decode it and treat it as the
  // first received message. Also echo the subprotocol back so strict clients
  // accept the handshake.
  let earlyData = null;
  const protoHeader = req.headers['sec-websocket-protocol'];
  if (protoHeader) {
    const first = String(protoHeader).split(',')[0].trim();
    // Only treat the token as early data when it is clean base64url and
    // decodes to at least a minimal VLESS header (18 bytes).
    if (/^[A-Za-z0-9_-]+$/.test(first)) {
      try {
        const decoded = Buffer.from(first, 'base64url');
        if (decoded.length >= 18) earlyData = decoded;
      } catch (_) {
        /* not early data — ignore */
      }
    }
  }
  wss.handleUpgrade(req, socket, head, (ws) => {
    handleVlessConnection(ws, earlyData);
  });
});

server.listen(PORT, () => {
  log(`[layero-vless] listening on :${PORT}, ws path ${WS_PATH}, uuid ${UUID}, node host ${NODE_HOST}`);
});
