/*
 * NetLine VPN — встроенные варианты «без своего сервера».
 *
 * Cloudflare WARP — бесплатная сеть Cloudflare. Устройство регистрируется анонимно (как
 * официальное приложение), ключи создаются здесь же. Способы подключения, от лучшего:
 *   h3 — MASQUE поверх HTTP/3 (QUIC, UDP 443);
 *   h2 — MASQUE поверх HTTP/2 (TCP 443, похоже на обычный HTTPS);
 *   wg — WireGuard с «шумом» перед рукопожатием (помогает, где WireGuard распознают по первому пакету).
 * MASQUE держит отдельное ядро netline-warp (локальный SOCKS5 с паролем), WireGuard — Xray.
 *
 * Обход блокировок (DPI) — без сервера вообще: соединения с заблокированными сайтами идут напрямую,
 * но начало TLS режется на части, чтобы фильтр провайдера не узнал имя сайта.
 */
(function (root) {
  'use strict';

  const API = 'https://api.cloudflareclient.com/v0a4471';
  const HEADERS = { 'User-Agent': 'WARP for Android', 'CF-Client-Version': 'a-6.35-4471', 'Content-Type': 'application/json; charset=UTF-8' };
  const H2_ENDPOINT = '162.159.198.2';
  const WG_ENDPOINT = '162.159.192.1:2408';
  const TERMS = 'https://www.cloudflare.com/application/terms/';
  const VARIANTS = ['h3', 'h2', 'wg'];
  const TITLES = { h3: 'MASQUE (HTTP/3)', h2: 'MASQUE (HTTP/2)', wg: 'WireGuard' };

  // ───────── байты ─────────

  function rand(n) {
    const a = new Uint8Array(n);
    (root.crypto || require('crypto').webcrypto).getRandomValues(a);
    return a;
  }
  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function b64(bytes) {
    let s = '';
    for (let i = 0; i < bytes.length; i += 3) {
      const n = (bytes[i] << 16) | ((bytes[i + 1] || 0) << 8) | (bytes[i + 2] || 0);
      s += B64[n >> 18 & 63] + B64[n >> 12 & 63] + (i + 1 < bytes.length ? B64[n >> 6 & 63] : '=') + (i + 2 < bytes.length ? B64[n & 63] : '=');
    }
    return s;
  }
  function unb64(s) {
    s = String(s || '').replace(/[^A-Za-z0-9+/_-]/g, '').replace(/-/g, '+').replace(/_/g, '/');
    const out = [];
    let buf = 0, bits = 0;
    for (let i = 0; i < s.length; i++) {
      buf = (buf << 6) | B64.indexOf(s[i]);
      bits += 6;
      if (bits >= 8) { bits -= 8; out.push((buf >> bits) & 255); }
    }
    return Uint8Array.from(out);
  }
  function hex(bytes) { return Array.prototype.map.call(bytes, function (b) { return ('0' + b.toString(16)).slice(-2); }).join(''); }
  function unhex(s) { const a = new Uint8Array(s.length / 2); for (let i = 0; i < a.length; i++) a[i] = parseInt(s.substr(i * 2, 2), 16); return a; }
  function concat() {
    const parts = Array.prototype.slice.call(arguments);
    const out = new Uint8Array(parts.reduce(function (n, p) { return n + p.length; }, 0));
    let o = 0;
    parts.forEach(function (p) { out.set(p, o); o += p.length; });
    return out;
  }
  function beToBig(b) { return b.length ? BigInt('0x' + hex(b)) : 0n; }
  function bigToBe(n, len) { let h = n.toString(16); while (h.length < len * 2) h = '0' + h; return unhex(h); }
  function leToBig(b) { return beToBig(Uint8Array.from(b).reverse()); }
  function bigToLe(n, len) { return bigToBe(n, len).reverse(); }
  function modpow(b, e, m) {
    let r = 1n;
    b %= m;
    while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n; }
    return r;
  }

  // ───────── X25519 (ключи WireGuard), RFC 7748 ─────────

  const P25519 = (1n << 255n) - 19n;
  function x25519(scalar, point) {
    const k = Uint8Array.from(scalar);
    k[0] &= 248; k[31] &= 127; k[31] |= 64;
    const u = Uint8Array.from(point);
    u[31] &= 127;
    const p = P25519, n = leToBig(k), x1 = leToBig(u) % p;
    let x2 = 1n, z2 = 0n, x3 = x1, z3 = 1n, swap = 0n, t;
    for (let i = 254; i >= 0; i--) {
      const bit = (n >> BigInt(i)) & 1n;
      swap ^= bit;
      if (swap) { t = x2; x2 = x3; x3 = t; t = z2; z2 = z3; z3 = t; }
      swap = bit;
      const a = (x2 + z2) % p, aa = a * a % p, b = (x2 - z2 + p) % p, bb = b * b % p, e = (aa - bb + p) % p;
      const c = (x3 + z3) % p, d = (x3 - z3 + p) % p, da = d * a % p, cb = c * b % p;
      const s1 = (da + cb) % p, s2 = (da - cb + p) % p;
      x3 = s1 * s1 % p;
      z3 = x1 * (s2 * s2 % p) % p;
      x2 = aa * bb % p;
      z2 = e * ((aa + 121665n * e) % p) % p;
    }
    if (swap) { x2 = x3; z2 = z3; }
    return bigToLe(x2 * modpow(z2, p - 2n, p) % p, 32);
  }
  /** Пара ключей WireGuard в base64 */
  function wgKeypair() {
    const k = rand(32);
    k[0] &= 248; k[31] &= 127; k[31] |= 64;
    const base = new Uint8Array(32); base[0] = 9;
    return { priv: b64(k), pub: b64(x25519(k, base)) };
  }

  // ───────── ECDSA P-256 (ключ устройства для MASQUE) ─────────

  const EP = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
  const EN = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
  const GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n;
  const GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n;
  function md(x) { x %= EP; return x < 0n ? x + EP : x; }
  // точки в координатах Якоби [X, Y, Z]; Z = 0 — бесконечность
  function pDouble(q) {
    const X = q[0], Y = q[1], Z = q[2];
    if (Z === 0n || Y === 0n) return [0n, 1n, 0n];
    const delta = md(Z * Z), gamma = md(Y * Y), beta = md(X * gamma);
    const alpha = md(3n * md(X - delta) * md(X + delta));
    const X3 = md(alpha * alpha - 8n * beta);
    const Z3 = md((Y + Z) * (Y + Z) - gamma - delta);
    const Y3 = md(alpha * (4n * beta - X3) - 8n * gamma * gamma);
    return [X3, Y3, Z3];
  }
  function pAdd(a, b) {
    if (a[2] === 0n) return b;
    if (b[2] === 0n) return a;
    const z1z1 = md(a[2] * a[2]), z2z2 = md(b[2] * b[2]);
    const u1 = md(a[0] * z2z2), u2 = md(b[0] * z1z1);
    const s1 = md(a[1] * b[2] * z2z2), s2 = md(b[1] * a[2] * z1z1);
    if (u1 === u2) return s1 === s2 ? pDouble(a) : [0n, 1n, 0n];
    const h = md(u2 - u1), r = md(s2 - s1), hh = md(h * h), hhh = md(hh * h);
    const X3 = md(r * r - hhh - 2n * u1 * hh);
    const Y3 = md(r * (u1 * hh - X3) - s1 * hhh);
    return [X3, Y3, md(h * a[2] * b[2])];
  }
  function pMul(k, pt) {
    let r = [0n, 1n, 0n];
    for (let i = k.toString(2).length - 1; i >= 0; i--) {
      r = pDouble(r);
      if ((k >> BigInt(i)) & 1n) r = pAdd(r, pt);
    }
    const zi = modpow(r[2], EP - 2n, EP), zi2 = md(zi * zi);
    return [md(r[0] * zi2), md(r[1] * zi2 * zi)];
  }
  const SPKI_P256 = unhex('3059301306072a8648ce3d020106082a8648ce3d030107034200');
  /** Ключ P-256: закрытый в SEC1 DER (как x509.MarshalECPrivateKey), открытый в PKIX DER */
  function ecKeypair() {
    const d = beToBig(rand(40)) % (EN - 1n) + 1n;
    const q = pMul(d, [GX, GY, 1n]);
    const pub = concat(Uint8Array.of(4), bigToBe(q[0], 32), bigToBe(q[1], 32));
    const sec1 = concat(unhex('30770201010420'), bigToBe(d, 32), unhex('a00a06082a8648ce3d030107a144034200'), pub);
    return { sec1: sec1, spki: concat(SPKI_P256, pub) };
  }

  // ───────── регистрация ─────────

  function cfTime(d) {
    const p = function (n, w) { n = String(Math.abs(n)); while (n.length < (w || 2)) n = '0' + n; return n; };
    const off = -d.getTimezoneOffset();
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + 'T' + p(d.getHours()) + ':' + p(d.getMinutes()) + ':' +
      p(d.getSeconds()) + '.' + p(d.getMilliseconds(), 3) + (off < 0 ? '-' : '+') + p(Math.floor(Math.abs(off) / 60)) + ':' + p(Math.abs(off) % 60);
  }

  /**
   * Запрос к Cloudflare. http(req) — функция программы: req = { method, url, headers, body } →
   * Promise<{ status, body }>. Сетевые ошибки она бросает сама.
   */
  async function call(http, method, path, body, token) {
    const headers = Object.assign({}, HEADERS);
    if (token) headers.Authorization = 'Bearer ' + token;
    const r = await http({ method: method, url: API + path, headers: headers, body: body ? JSON.stringify(body) : '' });
    let j = null;
    try { j = JSON.parse(r.body || 'null'); } catch (e) { j = null; }
    if (r.status === 200 && j) return j;
    if (r.status === 429) throw new Error('Cloudflare временно не регистрирует новые устройства с вашего адреса — попробуйте через 10–15 минут');
    const msg = j && j.errors && j.errors[0] && j.errors[0].message;
    throw new Error('Cloudflare не зарегистрировал устройство (ошибка ' + r.status + (msg ? ': ' + msg : '') + ')');
  }

  function hostOf(ep) {   // "1.2.3.4:0" → 1.2.3.4, "[2606::1]:0" → 2606::1
    ep = String(ep || '');
    const m = /^\[([^\]]+)\]/.exec(ep);
    if (m) return m[1];
    return ep.replace(/:\d+$/, '');
  }

  function peerOf(j) {
    const peer = j && j.config && j.config.peers && j.config.peers[0];
    if (!peer || !peer.public_key || !peer.endpoint) throw new Error('Неожиданный ответ Cloudflare при регистрации WARP');
    return peer;
  }

  /**
   * Зарегистрировать устройство. kind: 'masque' | 'wg'. Возвращает данные учётной записи для хранения.
   */
  async function register(kind, http) {
    const wg = kind === 'wg' ? wgKeypair() : null;
    const reg = await call(http, 'POST', '/reg', {
      key: wg ? wg.pub : b64(rand(32)), install_id: '', fcm_token: '', tos: cfTime(new Date()), model: 'PC',
      serial_number: hex(rand(8)), os_version: '', key_type: 'curve25519', tunnel_type: 'wireguard', locale: 'en_US'
    });
    if (!reg.id || !reg.token) throw new Error('Неожиданный ответ Cloudflare при регистрации WARP');
    const addr = (reg.config && reg.config.interface && reg.config.interface.addresses) || {};
    if (wg) {
      const peer = peerOf(reg);
      const reserved = Array.prototype.slice.call(unb64((reg.config && reg.config.client_id) || '')).slice(0, 3);
      return {
        id: reg.id, token: reg.token, private_key: wg.priv, public_key: wg.pub, peer_public_key: peer.public_key,
        // общий для всех устройств адрес WARP (engage.cloudflareclient.com) — без DNS, его могут подменить
        endpoint: WG_ENDPOINT,
        address: [addr.v4 ? addr.v4 + '/32' : '172.16.0.2/32'].concat(addr.v6 ? [addr.v6 + '/128'] : []),
        reserved: reserved.length === 3 ? reserved : [0, 0, 0]
      };
    }
    const ec = ecKeypair();
    const upd = await call(http, 'PATCH', '/reg/' + reg.id, { key: b64(ec.spki), key_type: 'secp256r1', tunnel_type: 'masque' }, reg.token);
    const peer = peerOf(upd);
    if (String(peer.public_key).indexOf('BEGIN PUBLIC KEY') < 0) throw new Error('Cloudflare не включил MASQUE для этого устройства');
    const ua = (upd.config && upd.config.interface && upd.config.interface.addresses) || addr;
    // формат настроек ядра netline-warp
    return {
      private_key: b64(ec.sec1),
      endpoint_v4: hostOf(peer.endpoint.v4),
      endpoint_v6: hostOf(peer.endpoint.v6),
      endpoint_h2_v4: H2_ENDPOINT,
      endpoint_h2_v6: '',
      endpoint_pub_key: peer.public_key,
      id: reg.id,
      access_token: reg.token,
      ipv4: ua.v4 || '',
      ipv6: ua.v6 || ''
    };
  }

  // ───────── «серверы» для сборки конфигурации ─────────

  /** WireGuard через Xray: перед рукопожатием — несколько случайных пакетов */
  function wgOutbound(acc) {
    return {
      tag: 'proxy', protocol: 'wireguard',
      settings: {
        secretKey: acc.private_key, address: acc.address, mtu: 1280, reserved: acc.reserved, noKernelTun: true,
        peers: [{ publicKey: acc.peer_public_key, endpoint: acc.endpoint, keepAlive: 25, allowedIPs: ['0.0.0.0/0', '::/0'] }]
      },
      streamSettings: { finalmask: { udp: [{ type: 'noise', settings: { reset: '30-60', noise: [
        { rand: '10-60', delay: '5-15' }, { rand: '10-60', delay: '5-15' }, { rand: '10-60', delay: '5-15' }
      ] } }] } }
    };
  }

  /** Скомпилированный «сервер» для сборки (как L.compile) */
  function node(variant, acc) {
    if (variant === 'dpi') return { name: 'Обход блокировок', proto: 'dpi', host: '', dpi: true };
    if (variant === 'wg') return { name: 'Cloudflare WARP', proto: 'warp', host: '', xray: { outbounds: [wgOutbound(acc)], main: 'proxy' } };
    return { name: 'Cloudflare WARP', proto: 'warp', host: '', warp: { http2: variant === 'h2' } };
  }

  /** Порядок попыток: сначала тот способ, что сработал в прошлый раз */
  function order(last) {
    if (VARIANTS.indexOf(last) < 0) return VARIANTS.slice();
    return [last].concat(VARIANTS.filter(function (v) { return v !== last; }));
  }

  const api = { API: API, TERMS: TERMS, VARIANTS: VARIANTS, TITLES: TITLES, register: register, node: node, order: order,
    wgOutbound: wgOutbound, wgKeypair: wgKeypair, ecKeypair: ecKeypair, x25519: x25519, b64: b64, unb64: unb64, cfTime: cfTime, hostOf: hostOf };
  root.NLWarp = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof self !== 'undefined' ? self : this);
