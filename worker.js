import { connect } from 'cloudflare:sockets';

// Cache KV di memori isolate. Workers reuse isolate, jadi KV tidak dibaca tiap request.
let cachedHash = '';
let cachedAt = 0;
const CACHE_MS = 60_000;

async function getTrojanHash(env) {
  // Fast path: env selalu menang dan tanpa I/O.
  if (env.TROJAN_PASSWORD_HASH) return env.TROJAN_PASSWORD_HASH.toLowerCase();
  const now = Date.now();
  if (cachedHash && now - cachedAt < CACHE_MS) return cachedHash;
  try {
    if (env.PROXY_KV) {
      // Key paling cepat: string polos, bukan JSON.
      const h = await env.PROXY_KV.get('trojan_hash');
      if (h) { cachedHash = h.trim().toLowerCase(); cachedAt = now; return cachedHash; }
      // Fallback: key 'config' dari worker lama (JSON).
      const cfg = await env.PROXY_KV.get('config', 'json');
      const h2 = cfg && (cfg.trojan_password_hash || cfg.trojan_hash);
      if (h2) { cachedHash = String(h2).trim().toLowerCase(); cachedAt = now; return cachedHash; }
    }
  } catch (_) { /* KV gagal -> hash kosong, koneksi ditolak aman */ }
  return '';
}

function makeWSStream(ws, earlyData) {
  let cancelled = false;
  return new ReadableStream({
    start(c) {
      ws.addEventListener('message', e => { if (!cancelled) c.enqueue(e.data); });
      ws.addEventListener('close', () => { if (!cancelled) c.close(); });
      ws.addEventListener('error', e => c.error(e));
      if (earlyData) {
        try {
          const s = atob(earlyData.replace(/-/g, '+').replace(/_/g, '/'));
          const b = new Uint8Array(s.length);
          for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i);
          c.enqueue(b.buffer);
        } catch (_) {}
      }
    },
    pull() {},
    cancel() { cancelled = true; try { ws.close(); } catch (_) {} },
  });
}

// Parse Trojan dari chunk pertama. Return {address, port, rawIndex} atau throw.
// Format: 56 byte hex SHA224 + CRLF + CMD(1) + ATYP(1) + ADDR + PORT(2) + CRLF + DATA
// CMD: 1 = TCP, 3 = UDP (ditolak di sini, lihat bawah)
function parseTrojan(buf, hash) {
  if (buf.length < 62) throw new Error('short');
  // Bandingkan 56 byte pertama saja, tanpa decode seluruh chunk.
  const got = new TextDecoder().decode(buf.subarray(0, 56)).toLowerCase();
  if (got !== hash) throw new Error('bad-password');
  if (buf[56] !== 13 || buf[57] !== 10) throw new Error('bad-crlf');
  const cmd = buf[58];
  if (cmd !== 1) throw new Error('udp-not-supported'); // TCP only = cepat
  const atyp = buf[59];
  let address, next;
  if (atyp === 1) { // IPv4
    address = `${buf[60]}.${buf[61]}.${buf[62]}.${buf[63]}`; next = 64;
  } else if (atyp === 3) { // domain
    const len = buf[60];
    address = new TextDecoder().decode(buf.subarray(61, 61 + len)); next = 61 + len;
  } else if (atyp === 4) { // IPv6
    const p = [];
    for (let i = 0; i < 8; i++) p.push(((buf[60 + i * 2] << 8) | buf[61 + i * 2]).toString(16));
    address = p.join(':'); next = 76;
  } else throw new Error('bad-atyp');
  const port = (buf[next] << 8) | buf[next + 1];
  if (buf[next + 2] !== 13 || buf[next + 3] !== 10) throw new Error('bad-crlf2');
  return { address, port, rawIndex: next + 4 };
}

async function handleTrojan(request, hash) {
  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();

  const early = request.headers.get('sec-websocket-protocol') || '';
  const wsStream = makeWSStream(server, early);
  let remote = null;       // TCP socket
  let writer = null;       // writer TCP

  wsStream.pipeTo(new WritableStream({
    async write(chunk) {
      if (remote) { await writer.write(chunk); return; } // fast path: teruskan mentah

      const buf = new Uint8Array(chunk);
      let parsed;
      try { parsed = parseTrojan(buf, hash); }
      catch (_) { try { server.close(1008); } catch (_) {} return; }

      // Blokir loop / IP privat (SSRF) — cek cepat, tanpa regex berat.
      const a = parsed.address;
      if (a.startsWith('10.') || a.startsWith('192.168.') || a.startsWith('127.') ||
          a.startsWith('172.16.') || a.startsWith('172.17.') || a.startsWith('172.18.') ||
          a.startsWith('172.19.') || a.startsWith('172.2') || a.startsWith('172.30.') || a.startsWith('172.31.')) {
        try { server.close(1008); } catch (_) {} return;
      }

      try {
        remote = connect({ hostname: a, port: parsed.port });
        writer = remote.writable.getWriter();
        // TCP -> WS: pipe langsung, tanpa buffering di JS.
        remote.readable.pipeTo(new WritableStream({
          write(c) { try { server.send(c); } catch (_) {} },
          close() { try { server.close(); } catch (_) {} },
          abort() { try { server.close(); } catch (_) {} },
        })).catch(() => { try { server.close(); } catch (_) {} });

        if (parsed.rawIndex < buf.length) {
          await writer.write(buf.slice(parsed.rawIndex).buffer);
        }
      } catch (_) {
        try { server.close(1011); } catch (_) {}
      }
    },
    close() { try { remote?.close(); } catch (_) {} },
    abort() { try { remote?.close(); } catch (_) {} },
  })).catch(() => { try { server.close(); } catch (_) {} });

  return new Response(null, { status: 101, webSocket: client });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.headers.get('Upgrade') === 'websocket') {
      const hash = await getTrojanHash(env);
      if (!hash) return new Response('TROJAN_PASSWORD_HASH belum diisi', { status: 503 });
      // Semua path WS = Trojan. Tidak ada routing VLESS/VMess lagi.
      return handleTrojan(request, hash);
    }

    // HTTP ringan — tanpa HTML besar.
    if (url.pathname === '/sub') {
      const domain = url.hostname;
      const pw = encodeURIComponent(env.TROJAN_PASSWORD || 'GANTI-PASSWORD');
      const link = `trojan://${pw}@${domain}:443?security=tls&sni=${domain}&type=ws&path=%2F#Trojan-CF-Fast`;
      return new Response(link + '\n', { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
    }
    if (url.pathname === '/api/config') {
      const hash = await getTrojanHash(env);
      return new Response(JSON.stringify({ protocol: 'trojan-only', trojan_hash_set: !!hash, path: '/', port: 443 }), { headers: { 'Content-Type': 'application/json' } });
    }
    return new Response('Trojan-only Worker OK\n/sub = link Trojan\n', { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
  },
};
