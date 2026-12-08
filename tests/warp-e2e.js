// Проверка Cloudflare WARP и «Обхода блокировок» по-настоящему: регистрация, ядра, сеть.
// Запускается в CI на Linux (bash tests/warp-e2e.sh). Цепочка та же, что в программе:
//   вход sing-box (SOCKS5 с паролем) → sing-box → netline-warp (MASQUE) или Xray (WireGuard) → Cloudflare.
//   node tests/warp-e2e.js <sing-box> <xray> <usque> <папка со списками>
'use strict';
const { spawn, execFileSync } = require('child_process');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const W = require('../ui/lib/warp.js');
const C = require('../ui/lib/config.js');

const [SB, XR, UQ, RULES] = process.argv.slice(2);
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nl-e2e-'));
const auth = { user: 'nl' + C.randomToken(4), pass: C.randomToken(16) };
let nextPort = 23000;
const port = () => nextPort++;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const results = [];

async function http(req) {
  const r = await fetch(req.url, { method: req.method, headers: req.headers, body: req.body || undefined, signal: AbortSignal.timeout(20000) });
  return { status: r.status, body: await r.text() };
}

function start(name, exe, args) {
  const log = fs.openSync(path.join(dir, name + '.log'), 'a');
  const p = spawn(exe, args, { stdio: ['ignore', log, log] });
  p.logName = name;
  return p;
}

async function waitPort(p, ms) {
  const end = Date.now() + (ms || 10000);
  while (Date.now() < end) {
    const ok = await new Promise((r) => {
      const s = net.connect(p, '127.0.0.1', () => { s.destroy(); r(true); });
      s.on('error', () => r(false));
    });
    if (ok) return true;
    await sleep(150);
  }
  return false;
}

function curl(args) {
  try { return execFileSync('curl', ['-sS', '-m', '12'].concat(args), { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }); } catch (e) { return 'ОШИБКА: ' + String(e.stderr || e.message).trim(); }
}

function tail(name) {
  try { return fs.readFileSync(path.join(dir, name + '.log'), 'utf8').trim().split('\n').slice(-8).join('\n'); } catch (e) { return ''; }
}

/** Поднять цепочку, как программа в режиме Android (вход SOCKS5 с паролем), и проверить */
async function chain(label, node, masque, check, tweak) {
  const ports = { clash: port(), inbound: port(), check: port(), warp: port(), xray: [port()] };
  const b = C.build({ nodes: [node], auto: false, mode: 'android', os: 'linux', ruDirect: false, rulesDir: RULES, ports, secret: 's', auth });
  if (tweak) tweak(b);
  const procs = [];
  try {
    if (b.warp) {
      const f = path.join(dir, label + '-warp.json');
      fs.writeFileSync(f, JSON.stringify(masque));
      procs.push(start(label + '-warp', UQ, ['-c', f, 'socks', '-b', '127.0.0.1', '-p', String(ports.warp), '-u', auth.user, '-w', auth.pass].concat(b.warp.http2 ? ['--http2'] : [])));
      if (!await waitPort(ports.warp)) throw new Error('ядро WARP не открыло порт');
    }
    if (b.xray) {
      const f = path.join(dir, label + '-xray.json');
      b.xray.log = { loglevel: 'debug' };   // чтобы при неудаче было видно рукопожатие WireGuard
      fs.writeFileSync(f, JSON.stringify(b.xray));
      procs.push(start(label + '-xray', XR, ['run', '-c', f]));
      if (!await waitPort(ports.xray[0])) throw new Error('Xray не открыл порт');
    }
    const f = path.join(dir, label + '-core.json');
    fs.writeFileSync(f, JSON.stringify(b.singbox));
    procs.push(start(label + '-core', SB, ['run', '-c', f, '-D', dir]));
    if (!await waitPort(ports.inbound)) throw new Error('sing-box не открыл порт');
    return await check(ports);
  } finally {
    procs.forEach((p) => { try { p.kill('SIGTERM'); } catch (e) { /* уже завершён */ } });
    await sleep(300);
  }
}

async function warpCheck(ports) {
  let out = '', first = '';
  for (let i = 0; i < 4; i++) {
    // проверка программы идёт через вход check-in: первый запрос — http://1.1.1.1 (через WARP — переадресация)
    first = curl(['-o', '/dev/null', '-w', '%{http_code}', '--socks5', auth.user + ':' + auth.pass + '@127.0.0.1:' + ports.check, 'http://1.1.1.1/cdn-cgi/trace']);
    const geo = curl(['--socks5', auth.user + ':' + auth.pass + '@127.0.0.1:' + ports.check, 'http://ip-api.com/line/?fields=status,countryCode,query']).trim().split(/\s+/);
    // а через основной вход — сайт по имени по HTTPS: Cloudflare сам говорит, что трафик идёт через WARP
    out = curl(['--socks5-hostname', auth.user + ':' + auth.pass + '@127.0.0.1:' + ports.inbound, 'https://www.cloudflare.com/cdn-cgi/trace']);
    if (/^warp=(on|plus)/m.test(out)) {
      const ip = (/^ip=(.*)$/m.exec(out) || [])[1], loc = (/^loc=(.*)$/m.exec(out) || [])[1];
      return 'warp=on, IP ' + ip + ', страна по Cloudflare ' + loc + ', по ip-api ' + (geo[0] === 'success' ? geo[1] : geo.join(' ')) + ', 1.1.1.1 → ' + first;
    }
    await sleep(2000);
  }
  throw new Error('1.1.1.1 → ' + first + '; ' + out.split('\n').slice(0, 3).join(' '));
}

async function step(name, fn) {
  try {
    const r = await fn();
    results.push(['✓', name, r]);
  } catch (e) {
    results.push(['✗', name, e.message]);
  }
}

(async function main() {
  let masque = null, wg = null;
  await step('Регистрация WARP (MASQUE): ключ P-256, PATCH', async () => {
    masque = await W.register('masque', http);
    return 'устройство ' + masque.id.slice(0, 8) + '…, вход ' + masque.endpoint_v4 + ', адрес ' + masque.ipv4;
  });
  await step('Регистрация WARP (WireGuard): ключ X25519', async () => {
    wg = await W.register('wg', http);
    return 'пир ' + wg.endpoint + ', reserved ' + JSON.stringify(wg.reserved);
  });
  if (masque) {
    await step('WARP через MASQUE HTTP/3', () => chain('h3', W.node('h3'), masque, warpCheck));
    await step('WARP через MASQUE HTTP/2', () => chain('h2', W.node('h2'), masque, warpCheck));
  }
  if (wg) {
    await step('WARP через WireGuard с шумом (Xray)', () => chain('wg', W.node('wg', wg), null, warpCheck));
    if (process.env.WG_DIAG) {
      // для сравнения: другие настройки шума (результат не влияет на программу)
      const wgOut = (b) => b.xray.outbounds.find((o) => o.protocol === 'wireguard');
      await step('· WireGuard без шума', () => chain('wg0', W.node('wg', wg), null, warpCheck, (b) => { delete wgOut(b).streamSettings; }));
      await step('· WireGuard, шум 1 пакет 10–30 байт', () => chain('wg1', W.node('wg', wg), null, warpCheck, (b) => {
        wgOut(b).streamSettings.finalmask.udp[0].settings = { reset: '30-60', noise: [{ rand: '10-30', delay: '10-30' }] };
      }));
      await step('· WireGuard с шумом, повтор', () => chain('wg2', W.node('wg', wg), null, warpCheck));
      await step('· WireGuard, шум 2 пакета 40–80 байт, без повтора', () => chain('wg3', W.node('wg', wg), null, warpCheck, (b) => {
        wgOut(b).streamSettings.finalmask.udp[0].settings = { reset: '0', noise: [{ rand: '40-80', delay: '5-10' }, { rand: '40-80', delay: '5-10' }] };
      }));
    }
  }
  await step('Обход блокировок: HTTPS по спискам с разбивкой TLS', () => chain('dpi', W.node('dpi'), null, async (ports) => {
    const via = auth.user + ':' + auth.pass + '@127.0.0.1:' + ports.inbound;
    const yt = curl(['-o', '/dev/null', '-w', '%{http_code}', '--socks5-hostname', via, 'https://www.youtube.com/generate_204']);
    const other = curl(['-o', '/dev/null', '-w', '%{http_code}', '--socks5-hostname', via, 'https://www.wikipedia.org/']);
    if (!/^2\d\d$|^30\d$/.test(yt)) throw new Error('youtube.com: ' + yt + '\n' + tail('dpi-core'));
    if (!/^2\d\d$|^30\d$/.test(other)) throw new Error('wikipedia.org: ' + other);
    return 'youtube.com → ' + yt + ' (с разбивкой), wikipedia.org → ' + other;
  }));

  console.log('\nРезультаты:');
  results.forEach((r) => console.log(r[0] + ' ' + r[1] + ': ' + r[2]));
  const failed = results.filter((r) => r[0] === '✗');
  if (failed.length) {
    console.log('\nЖурналы ядер:');
    fs.readdirSync(dir).filter((f) => f.endsWith('.log')).forEach((f) => {
      const all = fs.readFileSync(path.join(dir, f), 'utf8').split('\n');
      const wg = all.filter((l) => /wireguard|handshake|noise|finalmask/i.test(l)).slice(0, 12).join('\n');
      console.log('--- ' + f + '\n' + (wg ? wg + '\n…\n' : '') + tail(f.replace(/\.log$/, '')));
    });
  }
  process.exitCode = failed.length ? 1 : 0;
})();
