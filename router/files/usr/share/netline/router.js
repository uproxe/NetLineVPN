/*
 * NetLine VPN для роутера (OpenWrt): серверы и подписки, сборка конфигурации ядер, WARP, подключение и проверка.
 * Работает на QuickJS и использует те же модули, что программа для компьютера и Android (links, config, warp, diag).
 *
 *   netline <команда> [аргументы]   — ответ в JSON (его читает страница в LuCI)
 *
 * Команды для страницы: state, status, add, remove, remove-sub, update, select, set, connect, disconnect, why, log, warp-reset.
 * Служебные: worker (подключение в фоне), prepare (конфигурации для /etc/init.d/netline), boot-check, cron.
 */
'use strict';

const ROOT = std.getenv('NETLINE_ROOT') || '';            // для проверок вне роутера
const SHARE = ROOT + '/usr/share/netline';
const LIBEXEC = ROOT + '/usr/libexec/netline';
const ETC = ROOT + '/etc/netline';
const RUN = ROOT + '/var/run/netline';
const STATE = ETC + '/state.json';
const INIT = ROOT + '/etc/init.d/netline';
const XRAY = std.getenv('NETLINE_XRAY') || '/usr/bin/xray';
const SUB_UA = 'v2rayN/7.13.8 NetLineVPN/1.1';
// постоянные порты на 127.0.0.1
const PORTS = { clash: 20201, check: 20202, warp: 20203, bypass: 20230, bypassClash: 20231, xray: [20210, 20211, 20212, 20213, 20214, 20215, 20216, 20217] };
const HELPER = 'netline';   // пользователь для Xray и WARP: их трафик идёт мимо VPN

// ───────── то, чего нет в QuickJS ─────────

globalThis.self = globalThis;
if (typeof globalThis.crypto === 'undefined') {
  globalThis.crypto = {
    getRandomValues: function (a) {
      const f = std.open('/dev/urandom', 'rb');
      const b = new Uint8Array(a.length);
      f.read(b.buffer, 0, b.length);
      f.close();
      a.set(b);
      return a;
    }
  };
}
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
if (typeof globalThis.btoa === 'undefined') {
  globalThis.btoa = function (bin) {
    let s = '';
    for (let i = 0; i < bin.length; i += 3) {
      const a = bin.charCodeAt(i), b = bin.charCodeAt(i + 1), c = bin.charCodeAt(i + 2);
      const n = (a << 16) | ((b || 0) << 8) | (c || 0);
      s += B64[n >> 18 & 63] + B64[n >> 12 & 63] + (i + 1 < bin.length ? B64[n >> 6 & 63] : '=') + (i + 2 < bin.length ? B64[n & 63] : '=');
    }
    return s;
  };
}
if (typeof globalThis.atob === 'undefined') {
  globalThis.atob = function (s) {
    s = String(s).replace(/[\s=]/g, '');
    if (/[^A-Za-z0-9+/]/.test(s)) throw new Error('Неверный base64');
    let out = '', buf = 0, bits = 0;
    for (let i = 0; i < s.length; i++) {
      buf = (buf << 6) | B64.indexOf(s[i]);
      bits += 6;
      if (bits >= 8) { bits -= 8; out += String.fromCharCode((buf >> bits) & 255); }
    }
    return out;
  };
}
if (typeof globalThis.TextEncoder === 'undefined') {
  globalThis.TextEncoder = function () {};
  globalThis.TextEncoder.prototype.encode = function (str) {
    const out = [];
    for (const ch of String(str)) {
      let c = ch.codePointAt(0);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | c >> 6, 0x80 | c & 63);
      else if (c < 0x10000) out.push(0xe0 | c >> 12, 0x80 | c >> 6 & 63, 0x80 | c & 63);
      else out.push(0xf0 | c >> 18, 0x80 | c >> 12 & 63, 0x80 | c >> 6 & 63, 0x80 | c & 63);
    }
    return Uint8Array.from(out);
  };
}
if (typeof globalThis.TextDecoder === 'undefined') {
  globalThis.TextDecoder = function () {};
  globalThis.TextDecoder.prototype.decode = function (bytes) {
    let s = '';
    for (let i = 0; i < bytes.length;) {
      const b = bytes[i++];
      let c;
      if (b < 0x80) c = b;
      else if (b >= 0xf0) { c = (b & 7) << 18 | (bytes[i++] & 63) << 12 | (bytes[i++] & 63) << 6 | (bytes[i++] & 63); }
      else if (b >= 0xe0) { c = (b & 15) << 12 | (bytes[i++] & 63) << 6 | (bytes[i++] & 63); }
      else if (b >= 0xc0) { c = (b & 31) << 6 | (bytes[i++] & 63); }
      else c = 0xfffd;
      s += String.fromCodePoint(c);
    }
    return s;
  };
}

std.loadScript(SHARE + '/links.js');
std.loadScript(SHARE + '/config.js');
std.loadScript(SHARE + '/warp.js');
std.loadScript(SHARE + '/diag.js');
const L = globalThis.NLLinks, C = globalThis.NLConfig, W = globalThis.NLWarp, D = globalThis.NLDiag;

// ───────── файлы и процессы ─────────

function read(path) { const s = std.loadFile(path); return s === null ? null : s; }
function readJSON(path, def) {
  const s = read(path);
  if (s === null) return def;
  try { return JSON.parse(s); } catch (e) { return def; }
}
function write(path, text, mode) {
  const tmp = path + '.tmp';
  const fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode || 0o600);
  if (fd < 0) throw new Error('Не удалось записать ' + path);
  os.close(fd);
  const f = std.open(tmp, 'w');
  f.puts(text);
  f.close();
  os.rename(tmp, path);
}
function writeJSON(path, o, mode) { write(path, JSON.stringify(o), mode); }
function exists(path) { return os.stat(path)[1] === 0; }
function mkdirs(path, mode) {
  let cur = '';
  path.split('/').filter(Boolean).forEach(function (part) {
    cur += '/' + part;
    if (!exists(cur)) os.mkdir(cur, mode || 0o755);
  });
}
function rm(path) { os.remove(path); }

let tmpN = 0;
function tmpFile() { mkdirs(RUN, 0o750); return RUN + '/t' + myPid() + '-' + (tmpN++); }

/** Запустить программу и дождаться: { code, out, err } */
function run(args, opts) {
  opts = opts || {};
  const fo = tmpFile(), fe = tmpFile();
  const o = os.open(fo, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600);
  const e = os.open(fe, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600);
  const n = os.open('/dev/null', os.O_RDONLY);
  let code;
  try {
    code = os.exec(args, { block: true, usePath: true, stdin: n, stdout: o, stderr: e, env: opts.env });
  } finally {
    os.close(o); os.close(e); os.close(n);
  }
  const r = { code: code, out: read(fo) || '', err: read(fe) || '' };
  rm(fo); rm(fe);
  return r;
}
/** Запустить в фоне, вывод — в никуда; вернуть номер процесса */
function spawn(args) {
  const n = os.open('/dev/null', os.O_RDWR);
  const pid = os.exec(args, { block: false, usePath: true, stdin: n, stdout: n, stderr: n });
  os.close(n);
  return pid;
}
function myPid() {
  const r = os.readlink('/proc/self');
  return r[1] === 0 ? r[0] : '0';
}
function pidAlive(pid) { return !!pid && exists('/proc/' + pid); }
function running(name) { return run(['pidof', name]).code === 0; }
function log(msg) { run(['logger', '-t', 'netline', msg]); }

/** Порт слушается на этом устройстве (по /proc/net/tcp) */
function portOpen(port) {
  const hex = (':' + ('0000' + port.toString(16).toUpperCase()).slice(-4) + ' ');
  return ['/proc/net/tcp', '/proc/net/tcp6'].some(function (f) {
    const t = read(f) || '';
    return t.split('\n').some(function (l) { return l.indexOf(hex) > 0 && / 0A /.test(l.slice(l.indexOf(hex))); });
  });
}

/** HTTP через curl: { status, headers, body } */
function curl(o) {
  const body = tmpFile(), head = tmpFile();
  const args = ['curl', '-sS', '-L', '--max-redirs', '8', '--max-time', String(Math.round((o.timeout || 20000) / 1000)),
    '-o', body, '-D', head, '-w', '%{http_code}', '-X', o.method || 'GET'];
  Object.keys(o.headers || {}).forEach(function (k) { args.push('-H', k + ': ' + o.headers[k]); });
  let data = null;
  if (o.body) { data = tmpFile(); write(data, o.body); args.push('--data-binary', '@' + data); }
  if (o.proxy) args.push('-x', o.proxy);
  if (o.socks) args.push(o.socksName ? '--socks5-hostname' : '--socks5', o.socks);
  args.push(o.url);
  const r = run(args);
  const status = parseInt(r.out.trim(), 10) || 0;
  const res = { status: status, headers: {}, body: read(body) || '', error: r.code ? (r.err.trim().split('\n').pop() || 'curl: ' + r.code) : '' };
  // заголовки последнего ответа (после переадресаций)
  const blocks = (read(head) || '').split(/\r?\n\r?\n/).filter(function (b) { return /^HTTP\//.test(b.trim()); });
  const last = blocks.length ? blocks[blocks.length - 1] : '';
  last.split(/\r?\n/).slice(1).forEach(function (l) {
    const i = l.indexOf(':');
    if (i > 0) res.headers[l.slice(0, i).trim().toLowerCase()] = l.slice(i + 1).trim();
  });
  rm(body); rm(head); if (data) rm(data);
  return res;
}

function out(o) { std.out.puts(JSON.stringify(o) + '\n'); }

// ───────── данные ─────────

const DEFAULT = { v: 1, settings: { ruDirect: true }, selected: null, subs: [], nodes: [], warp: {} };
function loadState() {
  const s = readJSON(STATE, null) || {};
  const st = Object.assign({}, DEFAULT, s);
  st.settings = Object.assign({}, DEFAULT.settings, s.settings || {});
  st.subs = st.subs || []; st.nodes = st.nodes || []; st.warp = st.warp || {};
  return st;
}
function saveState(st) { mkdirs(ETC, 0o700); writeJSON(STATE, st, 0o600); }

/** Изменить данные под замком (страница, обновление подписок и подключение могут работать одновременно) */
function withState(fn) {
  mkdirs(RUN, 0o750);
  const lock = RUN + '/state.lock';
  for (let i = 0; i < 100; i++) {
    if (os.mkdir(lock, 0o700) === 0) break;
    const st = os.stat(lock);
    if (st[1] === 0 && Date.now() - st[0].mtime > 30000) { os.remove(lock); continue; }
    os.sleep(100);
  }
  try {
    const st = loadState();
    const r = fn(st);
    saveState(st);
    return r;
  } finally { os.remove(lock); }
}

function hash(s) {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193); }
  return (h >>> 0).toString(36);
}
function uid() { return Date.now().toString(36) + Math.random().toString(36).slice(2, 6); }
function withIds(nodes, prefix) {
  const seen = {};
  return nodes.map(function (n) {
    let id = prefix + hash(JSON.stringify(n.src));
    while (seen[id]) id += 'x';
    seen[id] = 1;
    return { id: id, name: n.name, proto: n.proto, host: n.host, port: n.port, src: n.src };
  });
}
function allNodes(st) {
  const a = [];
  st.subs.forEach(function (s) { s.nodes.forEach(function (n) { a.push(n); }); });
  st.nodes.forEach(function (n) { a.push(n); });
  return a;
}
const BUILTIN = { warp: 'Cloudflare WARP', dpi: 'Обход блокировок' };
function selection(st) {
  const sel = st.selected || {};
  if (sel.builtin && BUILTIN[sel.builtin]) return { builtin: sel.builtin, nodes: [], auto: false, label: BUILTIN[sel.builtin] };
  if (sel.auto) {
    const sub = st.subs.filter(function (s) { return s.id === sel.auto; })[0];
    if (sub && sub.nodes.length) return { nodes: sub.nodes, auto: true, label: 'Авто — ' + sub.name };
  }
  const all = allNodes(st);
  if (sel.id) { const n = all.filter(function (x) { return x.id === sel.id; })[0]; if (n) return { nodes: [n], auto: false, label: n.name }; }
  return all[0] ? { nodes: [all[0]], auto: false, label: all[0].name } : null;
}

// ───────── подписки ─────────

function fetchSub(url) {
  const r = curl({ url: url, timeout: 25000, headers: { 'User-Agent': SUB_UA, Accept: '*/*' } });
  if (!r.status) throw new Error('Сервер подписки недоступен: ' + r.error);
  if (r.status < 200 || r.status >= 300) throw new Error('Сервер подписки ответил ошибкой ' + r.status);
  const p = L.parseSubscription(r.body);
  return { nodes: p.nodes, errors: p.errors, info: L.parseUserInfo(r.headers['subscription-userinfo']),
    title: L.parseTitle(r.headers['profile-title']), interval: parseInt(r.headers['profile-update-interval'], 10) || 0 };
}

function cmdAdd(text, name, user, pass) {
  const r = L.detect(text, { name: name });
  if (r.kind === 'url') {
    const st0 = loadState();
    if (st0.subs.some(function (s) { return s.url === r.url; })) throw new Error('Эта подписка уже добавлена');
    const f = fetchSub(r.url);   // скачиваем вне замка: это может быть долго
    const host = (/^https?:\/\/([^/:?#]+)/i.exec(r.url) || [])[1] || r.url;
    return withState(function (st) {
      const id = uid();
      const sub = { id: id, name: f.title || host, autoName: f.title || host, url: r.url, updated: Date.now(), info: f.info,
        interval: f.interval, nodes: withIds(f.nodes, id + '-') };
      st.subs.push(sub);
      st.selected = sub.nodes.length > 1 ? { auto: id } : (sub.nodes[0] ? { id: sub.nodes[0].id } : st.selected);
      return { ok: true, message: 'Подписка добавлена: ' + sub.nodes.length + ' серв.' + (f.errors.length ? ' · не подошло: ' + f.errors.length : '') };
    });
  }
  let nodes = r.nodes, errors = r.errors || [];
  if (r.kind === 'ovpn') {
    if (r.needAuth && !user) return { needAuth: true };
    nodes = [L.nodeFromCompiled(L.ovpnNode(r.text, user || '', pass || '', name || ''))];
  }
  return withState(function (st) {
    const have = {};
    allNodes(st).forEach(function (n) { have[n.id] = 1; });
    const fresh = withIds(nodes, 'm').filter(function (n) { return !have[n.id]; });
    st.nodes = st.nodes.concat(fresh);
    if (fresh.length) st.selected = { id: fresh[0].id };
    let msg = fresh.length === 1 ? 'Сервер добавлен' : (fresh.length ? 'Добавлено серверов: ' + fresh.length : 'Такой сервер уже есть');
    if (errors.length) msg += ' · не подошло: ' + errors.length;
    return { ok: true, message: msg };
  });
}

/** Обновить подписки. only — номер подписки; force — не смотреть на интервал. Возвращает, изменилось ли выбранное */
function updateSubs(only, force) {
  const st0 = loadState();
  const before = JSON.stringify((selection(st0) || {}).nodes || []);
  const done = [], fails = [];
  st0.subs.forEach(function (s) {
    if (only && s.id !== only) return;
    const hours = s.interval > 0 ? s.interval : 12;
    if (!force && Date.now() - (s.updated || 0) < hours * 3600 * 1000) return;
    try { done.push({ id: s.id, r: fetchSub(s.url) }); } catch (e) { fails.push(s.name + ': ' + e.message); }
  });
  let changed = false;
  withState(function (st) {
    done.forEach(function (d) {
      const s = st.subs.filter(function (x) { return x.id === d.id; })[0];
      if (!s) return;
      s.nodes = withIds(d.r.nodes, s.id + '-');
      s.info = d.r.info || s.info;
      s.interval = d.r.interval || s.interval;
      if (d.r.title && s.name === s.autoName) { s.name = d.r.title; s.autoName = d.r.title; }
      s.updated = Date.now();
    });
    changed = JSON.stringify((selection(st) || {}).nodes || []) !== before;
  });
  return { updated: done.length, errors: fails, changed: changed };
}

// ───────── состояние подключения ─────────

function status() { return readJSON(RUN + '/status.json', { state: 'off' }); }
function setStatus(o) { mkdirs(RUN, 0o750); writeJSON(RUN + '/status.json', o, 0o644); }
function cancelled() { return exists(RUN + '/cancel'); }
function serviceEnabled() { return run([INIT, 'enabled']).code === 0; }

/** Пользователь для вспомогательных ядер (создаётся при установке; на всякий случай — и здесь) */
function helperUid() {
  const find = function () {
    const line = (read(ROOT + '/etc/passwd') || '').split('\n').filter(function (l) { return l.indexOf(HELPER + ':') === 0; })[0];
    return line ? parseInt(line.split(':')[2], 10) : 0;
  };
  let id = find();
  if (!id && !ROOT) {
    run(['/bin/sh', '-c', '. /lib/functions.sh; group_add ' + HELPER + ' 5567; user_add ' + HELPER + ' 5567 5567 ' + HELPER + ' /var/run/netline /bin/false']);
    id = find();
  }
  return id;
}

/** Собрать конфигурации для службы. variant — способ WARP (h3 | h2) */
function prepare(variant) {
  const st = loadState();
  const sel = selection(st);
  if (!sel) throw new Error('Добавьте сервер или выберите Cloudflare WARP / «Обход блокировок»');
  const compiled = [], used = [];
  if (sel.builtin === 'warp') {
    if (!st.warp.masque) throw new Error('WARP ещё не зарегистрирован');
    compiled.push(W.node(variant || st.warp.lastOk || 'h3', st.warp.masque)); used.push({ name: BUILTIN.warp });
  } else if (sel.builtin === 'dpi') {
    compiled.push(W.node('dpi')); used.push({ name: BUILTIN.dpi });
  } else {
    const errs = [];
    sel.nodes.forEach(function (n) {
      try { compiled.push(L.compile(n.src)); used.push(n); } catch (e) { errs.push(e.message); }
    });
    if (!compiled.length) throw new Error(errs[0] || 'Этот сервер не поддерживается');
  }
  const xray = exists(XRAY);
  // на роутере без Xray серверы «только для Xray» пропускаем в автовыборе, а одиночный — ошибка
  let list = compiled, names = used;
  if (sel.auto && !xray) {
    const keep = compiled.map(function (c, i) { return C.plan(c).kind !== 'xray' ? i : -1; }).filter(function (i) { return i >= 0; });
    if (keep.length) { list = keep.map(function (i) { return compiled[i]; }); names = keep.map(function (i) { return used[i]; }); }
  }
  const auth = { user: 'nl' + C.randomToken(4), pass: C.randomToken(16) };
  const secret = C.randomToken(16);
  const uidH = helperUid();
  const b = C.build({ nodes: list, auto: sel.auto, mode: 'router', os: 'openwrt', ruDirect: st.settings.ruDirect,
    rulesDir: SHARE + '/rules', xray: xray, helperUid: uidH,
    ports: { clash: PORTS.clash, check: PORTS.check, warp: PORTS.warp, xray: PORTS.xray }, secret: secret, auth: auth });
  mkdirs(RUN, 0o750);
  ['singbox.json', 'xray.json', 'warp.json'].forEach(function (f) { rm(RUN + '/' + f); });
  writeJSON(RUN + '/singbox.json', b.singbox, 0o600);
  if (b.xray) writeJSON(RUN + '/xray.json', b.xray, 0o640);
  if (b.warp) write(RUN + '/warp.json', JSON.stringify(st.warp.masque), 0o640);
  const tagNames = {};
  Object.keys(b.tags).forEach(function (t) { tagNames[t] = names[b.tags[t]].name; });
  const info = { label: sel.auto ? 'Авто — ' + ((st.subs.filter(function (s) { return s.id === st.selected.auto; })[0] || {}).name || '') : names[0].name,
    builtin: sel.builtin || '', variant: b.warp ? (b.warp.http2 ? 'h2' : 'h3') : '', user: auth.user, pass: auth.pass, secret: secret,
    clash: PORTS.clash, check: PORTS.check, warp: b.warp ? PORTS.warp : 0, http2: b.warp ? b.warp.http2 : false, xray: !!b.xray, names: tagNames };
  writeJSON(RUN + '/run.json', info, 0o600);
  // для /etc/init.d/netline: только то, что нужно запустить
  const env = ['NL_USER=' + auth.user, 'NL_PASS=' + auth.pass, 'NL_WARP_PORT=' + (b.warp ? PORTS.warp : ''),
    'NL_WARP_H2=' + (b.warp && b.warp.http2 ? 1 : ''), 'NL_XRAY=' + (b.xray ? XRAY : ''), 'NL_HELPER=' + (uidH ? HELPER : '')];
  write(RUN + '/env', env.join('\n') + '\n', 0o600);
  if (!ROOT) run(['/bin/sh', '-c', 'chown root:' + HELPER + ' ' + RUN + ' ' + RUN + '/xray.json ' + RUN + '/warp.json 2>/dev/null; chmod 750 ' + RUN]);
  return info;
}

/** Последние строки журнала ядер (системный журнал OpenWrt) начиная с последнего подключения */
function coreLog(max) {
  const r = run(['logread', '-l', '400']);
  const lines = r.out.split('\n').filter(function (l) { return /netline|\bxray\[/.test(l); });
  let from = 0;
  for (let i = lines.length - 1; i >= 0; i--) { if (/=====/.test(lines[i])) { from = i; break; } }
  return lines.slice(from).slice(-(max || 80)).join('\n');
}

/** Ядро остановилось: последняя строка с ошибкой */
function coreError() {
  const lines = coreLog(40).split('\n').filter(function (l) { return /netline-(core|warp)|xray/i.test(l); });
  const bad = lines.filter(function (l) { return /fatal|error|failed|panic/i.test(l); }).pop() || '';
  const low = bad.toLowerCase();
  if (/address already in use/.test(low)) return 'Порт занят другой программой (возможно, запущен PassWall, SSClash или другой VPN)';
  if (/operation not permitted|permission denied/.test(low)) return 'Нет прав на создание VPN (не установлен kmod-tun?)';
  if (/config not loaded|failed to parse private key/.test(low)) return 'Ядро WARP не приняло регистрацию — сбросьте регистрацию WARP';
  const msg = bad.replace(/^.*?(netline-core|netline-warp|xray)(\[\d+\])?:\s*/, '').replace(/^(\+\d{4} )?[\d-]+ [\d:]+ /, '');
  return msg ? 'Ядро VPN остановилось: ' + msg.slice(0, 240) : 'Ядро VPN неожиданно остановилось';
}

/** Один запрос проверки через вход check-in (он всегда идёт через сервер) */
function checkOnce(info) {
  const via = info.user + ':' + info.pass + '@127.0.0.1:' + info.check;
  const errs = [];
  let reached = false;
  let r = curl({ url: 'http://1.1.1.1/cdn-cgi/trace', socks: via, timeout: 8000 });
  if (r.status === 200) {
    const ip = (/^ip=(.+)$/m.exec(r.body) || [])[1], loc = (/^loc=(.+)$/m.exec(r.body) || [])[1];
    if (ip) return { ok: true, ip: ip.trim(), country: (loc || '').trim() };
  }
  if (r.status > 0) reached = true;   // через WARP 1.1.1.1 отвечает переадресацией — связь есть
  else errs.push('1.1.1.1: ' + (r.error || 'нет ответа'));
  r = curl({ url: 'http://ip-api.com/line/?fields=status,countryCode,query', socks: via, socksName: true, timeout: 8000 });
  if (r.status === 200) {
    const p = r.body.trim().split(/\s+/);
    if (p[0] === 'success') return { ok: true, ip: p[2] || '', country: p[1] || '' };
  }
  if (reached || r.status > 0) return { ok: true, ip: '', country: '' };
  errs.push('ip-api.com: ' + (r.error || 'нет ответа'));
  r = curl({ url: 'http://cp.cloudflare.com/generate_204', socks: via, socksName: true, timeout: 8000 });
  if (r.status > 0) return { ok: true, ip: '', country: '' };
  errs.push('cp.cloudflare.com: ' + (r.error || 'нет ответа'));
  return { ok: false, error: errs.join('; ') };
}

/** Перезапустить службу и проверить, что трафик идёт. Бросает ошибку с понятным текстом */
function startAndCheck(variant, timeout) {
  write(RUN + '/variant', variant || '', 0o600);
  log('===== подключение' + (variant ? ' (WARP ' + W.TITLES[variant] + ')' : '') + ' =====');
  const r = run([INIT, 'restart']);
  if (r.code !== 0 && !running('netline-core')) throw new Error((r.err || r.out).trim().split('\n').pop() || 'Служба не запустилась');
  const info = readJSON(RUN + '/run.json', null);
  if (!info) throw new Error((r.err || r.out).trim().split('\n').pop() || 'Не удалось собрать настройки');
  // ждём, пока ядро откроет порт проверки
  const t0 = Date.now();
  while (!portOpen(info.check)) {
    if (cancelled()) throw new Error('Подключение отменено');
    if (Date.now() - t0 > 2500 && !running('netline-core')) throw new Error(coreError());
    if (Date.now() - t0 > 25000) throw new Error('Ядро VPN не ответило вовремя');
    os.sleep(200);
  }
  setStatus(Object.assign(status(), { stage: 'check' }));
  const end = Date.now() + timeout;
  let last = '';
  while (Date.now() < end) {
    if (cancelled()) throw new Error('Подключение отменено');
    if (!running('netline-core') || (info.warp && !running('netline-warp'))) throw new Error(coreError());
    const c = checkOnce(info);
    if (c.ok) return Object.assign(c, { label: info.label });
    last = c.error;
    os.sleep(700);
  }
  log('проверка не пройдена: ' + last);
  throw new Error('Сервер не пропускает трафик — интернет через него не работает');
}

/** HTTP для регистрации WARP: напрямую, а если не вышло — через временный «обход блокировок» */
function warpHttp() {
  let bypass = 0;
  const req = function (q) {
    if (cancelled()) throw new Error('Подключение отменено');
    const o = { url: q.url, method: q.method, headers: q.headers, body: q.body, timeout: 15000 };
    if (bypass) o.proxy = 'http://127.0.0.1:' + PORTS.bypass;
    let r = curl(o);
    if (!r.status && !bypass) {
      bypass = startBypass();
      o.proxy = 'http://127.0.0.1:' + PORTS.bypass;
      r = curl(o);
    }
    if (!r.status) throw new Error('Сайт регистрации Cloudflare недоступен: ' + r.error);
    return Promise.resolve({ status: r.status, body: r.body });
  };
  req.close = function () { if (bypass > 0) { os.kill(bypass, os.SIGTERM); os.waitpid(bypass, 0); } };
  return req;
}
function startBypass() {
  const f = RUN + '/bypass.json';
  writeJSON(f, C.bypassConfig({ port: PORTS.bypass, clash: PORTS.bypassClash, secret: C.randomToken(16), os: 'openwrt' }), 0o600);
  const pid = spawn([LIBEXEC + '/netline-core', 'run', '-c', f, '-D', RUN]);
  for (let i = 0; i < 40 && !portOpen(PORTS.bypass); i++) os.sleep(150);
  return pid || -1;
}

/** Подключение (в фоне): регистрация WARP, запуск, проверка, для WARP — запасной способ */
async function cmdWorker() {
  mkdirs(RUN, 0o750);
  const me = myPid();
  const other = read(RUN + '/worker.pid');
  if (other && other.trim() !== me && pidAlive(other.trim())) return { ok: true, busy: true };
  write(RUN + '/worker.pid', me, 0o600);
  try {
    const st = loadState();
    const sel = selection(st);
    if (!sel) throw new Error('Добавьте сервер или выберите Cloudflare WARP / «Обход блокировок»');
    const base = { state: 'connecting', stage: 'start', label: sel.label, at: Date.now() };
    setStatus(base);
    if (sel.builtin === 'warp') {
      if (!st.warp.masque) {
        setStatus(Object.assign({}, base, { note: 'WARP: регистрируем устройство в Cloudflare' }));
        const http = warpHttp();
        let acc;
        try { acc = await W.register('masque', http); } finally { http.close(); }
        withState(function (s) { s.warp.masque = acc; });
      }
      // на роутере — MASQUE (HTTP/3, затем HTTP/2): WireGuard через Xray тут не используем
      const order = W.order(st.warp.lastOk).filter(function (v) { return v !== 'wg'; });
      const steps = [];
      for (let i = 0; i < order.length; i++) {
        const v = order[i];
        setStatus(Object.assign({}, base, { note: 'WARP: пробуем ' + W.TITLES[v] + ' — способ ' + (i + 1) + ' из ' + order.length }));
        try {
          const ok = startAndCheck(v, 15000);
          withState(function (s) { s.warp.lastOk = v; });
          return connected(ok);
        } catch (e) {
          if (/отмен/i.test(e.message)) throw e;
          steps.push({ name: W.TITLES[v], error: e.message });
        }
      }
      const err = new Error('Cloudflare WARP недоступен: не сработал ни один из ' + order.length + ' способов подключения');
      err.steps = steps;
      throw err;
    }
    return connected(startAndCheck('', 20000));
  } catch (e) {
    const off = { state: 'off' };
    run([INIT, 'stop']);
    run([INIT, 'disable']);
    if (/отмен/i.test(e.message)) setStatus(off);
    else setStatus({ state: 'error', error: e.message, steps: e.steps || null, at: Date.now(), label: (selection(loadState()) || {}).label || '' });
    return { ok: false, error: e.message };
  } finally {
    rm(RUN + '/worker.pid');
    rm(RUN + '/variant');
  }
}
function connected(ok) {
  run([INIT, 'enable']);   // включится и после перезагрузки роутера
  setStatus({ state: 'on', since: Date.now(), ip: ok.ip, country: ok.country, label: ok.label });
  return { ok: true };
}

function cmdConnect() {
  mkdirs(RUN, 0o750);
  rm(RUN + '/cancel');
  const st = loadState();
  const sel = selection(st);
  if (!sel) throw new Error('Добавьте сервер или выберите Cloudflare WARP / «Обход блокировок»');
  if (sel.builtin === 'warp' && !st.warp.accepted) throw new Error('Сначала примите условия Cloudflare WARP');
  setStatus({ state: 'connecting', stage: 'start', label: sel.label, at: Date.now() });
  spawn(['/bin/sh', '-c', 'exec /usr/bin/netline worker']);
  return { ok: true };
}

function cmdDisconnect() {
  mkdirs(RUN, 0o750);
  write(RUN + '/cancel', '1', 0o600);
  run([INIT, 'stop']);
  run([INIT, 'disable']);
  setStatus({ state: 'off' });
  return { ok: true };
}

/** Состояние для страницы: из файла, но с поправкой на то, что ядро могло остановиться */
function liveStatus() {
  const s = status();
  const up = running('netline-core');
  if (s.state === 'on' && !up) return { state: 'error', error: coreError(), label: s.label, at: Date.now() };
  if ((s.state === 'off' || !s.state) && up) return { state: 'on', label: (readJSON(RUN + '/run.json', {}) || {}).label || '', unchecked: true };
  if (s.state === 'connecting' && !pidAlive((read(RUN + '/worker.pid') || '').trim()) && Date.now() - (s.at || 0) > 5000) {
    return { state: up ? 'on' : 'off', label: s.label };
  }
  return s;
}

/** Скорость: одно значение из потока /traffic (байт в секунду) */
function traffic() {
  const info = readJSON(RUN + '/run.json', null);
  if (!info || !running('netline-core')) return null;
  const r = run(['curl', '-s', '-N', '--max-time', '1.6', '-H', 'Authorization: Bearer ' + info.secret, 'http://127.0.0.1:' + info.clash + '/traffic']);
  const line = r.out.trim().split('\n').filter(Boolean).pop();
  try { const t = JSON.parse(line); return { up: t.up || 0, down: t.down || 0 }; } catch (e) { return null; }
}

/** Другие VPN-службы, которые будут мешать (по запущенным процессам) */
function conflicts() {
  const found = {};
  const rd = os.readdir(ROOT + '/proc');
  (rd[1] === 0 ? rd[0] : []).forEach(function (pid) {
    if (!/^\d+$/.test(pid)) return;
    const cmd = (read(ROOT + '/proc/' + pid + '/cmdline') || '').replace(/\0/g, ' ');
    if (!cmd || /netline/.test(cmd)) return;
    if (/passwall2/.test(cmd)) found['PassWall 2'] = 1;
    else if (/passwall/.test(cmd)) found['PassWall'] = 1;
    else if (/v2raya/i.test(cmd)) found['v2rayA'] = 1;
    else if (/homeproxy/.test(cmd)) found['HomeProxy'] = 1;
    else if (/podkop/.test(cmd)) found['Podkop'] = 1;
    else if (/openclash/i.test(cmd)) found['OpenClash'] = 1;
    else if (/(^|\/)(clash|mihomo)( |$)/.test(cmd)) found['Clash / Mihomo (SSClash и др.)'] = 1;
    else if (/(^|\/)sing-box( |$)/.test(cmd)) found['sing-box'] = 1;
    else if (/(^|\/)xray( |$)/.test(cmd)) found['Xray'] = 1;
  });
  return Object.keys(found);
}

function publicState() {
  const st = loadState();
  const strip = function (n) { return { id: n.id, name: n.name, proto: n.proto, host: n.host, port: n.port }; };
  return {
    version: (read(SHARE + '/VERSION') || '').trim(),
    settings: st.settings,
    selected: st.selected,
    current: (selection(st) || {}).label || '',
    nodes: st.nodes.map(strip),
    subs: st.subs.map(function (s) { return { id: s.id, name: s.name, url: s.url, updated: s.updated, info: s.info, nodes: s.nodes.map(strip) }; }),
    warp: { accepted: !!st.warp.accepted, registered: !!st.warp.masque, lastOk: st.warp.lastOk || '' },
    xray: exists(XRAY),
    conflicts: conflicts(),
    status: liveStatus()
  };
}

function maybeReconnect() {
  if (running('netline-core') || status().state === 'connecting') return cmdConnect();
  return { ok: true };
}

// ───────── команды ─────────

async function main(args) {
  const cmd = args[0] || 'state';
  switch (cmd) {
    case 'state': return publicState();
    case 'status': return Object.assign(liveStatus(), { speed: args[1] === 'speed' ? traffic() : undefined });
    case 'add': {
      const r = cmdAdd(args[1] || '', args[2] || '', args[3] || '', args[4] || '');
      if (r.ok) maybeReconnect();
      return r;
    }
    case 'remove': {
      withState(function (st) {
        st.nodes = st.nodes.filter(function (n) { return n.id !== args[1]; });
        if (st.selected && st.selected.id === args[1]) st.selected = null;
      });
      return { ok: true };
    }
    case 'remove-sub': {
      withState(function (st) {
        st.subs = st.subs.filter(function (s) { return s.id !== args[1]; });
        if (st.selected && (st.selected.auto === args[1] || String(st.selected.id || '').indexOf(args[1] + '-') === 0)) st.selected = null;
      });
      return { ok: true };
    }
    case 'update': {
      const r = updateSubs(args[1] || '', true);
      if (r.changed) maybeReconnect();
      if (!r.updated && r.errors.length) throw new Error(r.errors[0]);
      return { ok: true, updated: r.updated, errors: r.errors };
    }
    case 'select': {
      const kind = args[1], id = args[2];
      withState(function (st) {
        st.selected = kind === 'auto' ? { auto: id } : kind === 'builtin' ? { builtin: id } : { id: id };
      });
      return maybeReconnect();
    }
    case 'set': {
      const key = args[1], val = args[2];
      withState(function (st) {
        if (key === 'ruDirect') st.settings.ruDirect = val === '1' || val === 'true';
        else if (key === 'warpAccepted') st.warp.accepted = val === '1' || val === 'true';
        else throw new Error('Неизвестная настройка ' + key);
      });
      return key === 'ruDirect' ? maybeReconnect() : { ok: true };
    }
    case 'warp-register': {
      // регистрация без подключения (для проверки; при подключении она делается сама)
      const http = warpHttp();
      let acc;
      try { acc = await W.register('masque', http); } finally { http.close(); }
      withState(function (st) { st.warp.masque = acc; });
      return { ok: true };
    }
    case 'warp-reset': {
      withState(function (st) { delete st.warp.masque; delete st.warp.lastOk; });
      return { ok: true };
    }
    case 'connect': return cmdConnect();
    case 'disconnect': return cmdDisconnect();
    case 'worker': return await cmdWorker();
    case 'prepare': {
      // для /etc/init.d/netline; способ WARP — из попытки подключения или последний сработавший
      const v = (read(RUN + '/variant') || '').trim();
      return prepare(v);
    }
    case 'boot-check': {
      // после загрузки роутера: служба уже запущена — проверяем и показываем страну и IP
      os.sleep(5000);
      const info = readJSON(RUN + '/run.json', null);
      if (!info) return { ok: false };
      for (let i = 0; i < 20; i++) {
        if (!running('netline-core')) break;
        const c = checkOnce(info);
        if (c.ok) { setStatus({ state: 'on', since: Date.now(), ip: c.ip, country: c.country, label: info.label }); return { ok: true }; }
        os.sleep(3000);
      }
      setStatus({ state: 'error', error: running('netline-core') ? 'Сервер не пропускает трафик — интернет через него не работает' : coreError(), at: Date.now(), label: info.label });
      return { ok: false };
    }
    case 'cron': {
      const r = updateSubs('', false);
      if (r.changed && running('netline-core')) cmdConnect();
      return { ok: true, updated: r.updated };
    }
    case 'why': {
      const s = liveStatus();
      const logText = coreLog(60);
      const d = D.explain({ error: s.error || 'Не удалось подключиться', log: logText, warp: /WARP/.test(s.error || '') || (s.label === BUILTIN.warp), steps: s.steps });
      return { reason: d.reason, hints: d.hints, error: s.error || '', steps: s.steps || null, label: s.label || '', at: s.at || 0, log: logText };
    }
    case 'log': return { log: coreLog(200) };
    default: throw new Error('Неизвестная команда: ' + cmd);
  }
}

main(scriptArgs.slice(1)).then(function (r) { out(r); std.exit(0); }, function (e) {
  out({ error: e && e.message ? e.message : String(e) });
  std.exit(1);
});
