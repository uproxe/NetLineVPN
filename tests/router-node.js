// Запуск router.js (версия для роутера) под Node: подменяет модули std и os из QuickJS.
// Нужен для быстрых проверок логики без роутера и без QuickJS:
//   NETLINE_ROOT=<папка> node tests/router-node.js <команда> [аргументы]
// В <папка>/usr/share/netline должны лежать links.js, config.js, warp.js, diag.js (их кладёт tests/router-test.sh).
'use strict';
const fs = require('fs');
const vm = require('vm');
const path = require('path');
const cp = require('child_process');

const fds = {};
const std = {
  getenv: (k) => process.env[k],
  loadScript: (f) => vm.runInThisContext(fs.readFileSync(f, 'utf8'), { filename: f }),
  loadFile: (f) => { try { return fs.readFileSync(f, 'utf8'); } catch (e) { return null; } },
  open: (f, mode) => {
    const fd = fs.openSync(f, mode.replace('b', ''));
    return {
      puts: (s) => fs.writeSync(fd, s),
      read: (buf, pos, len) => fs.readSync(fd, new Uint8Array(buf), pos, len, null),
      close: () => fs.closeSync(fd)
    };
  },
  out: { puts: (s) => process.stdout.write(s) },
  exit: (n) => process.exit(n)
};
const os = {
  O_RDONLY: fs.constants.O_RDONLY, O_WRONLY: fs.constants.O_WRONLY, O_RDWR: fs.constants.O_RDWR,
  O_CREAT: fs.constants.O_CREAT, O_TRUNC: fs.constants.O_TRUNC, SIGTERM: 15,
  open: (f, flags, mode) => { try { return fs.openSync(f, flags, mode); } catch (e) { return -1; } },
  close: (fd) => fs.closeSync(fd),
  rename: (a, b) => fs.renameSync(a, b),
  remove: (f) => { try { fs.rmSync(f, { recursive: false }); return 0; } catch (e) { try { fs.rmdirSync(f); return 0; } catch (e2) { return -1; } } },
  mkdir: (f, mode) => { try { fs.mkdirSync(f, mode); return 0; } catch (e) { return -17; } },
  stat: (f) => { try { const s = fs.statSync(f); return [{ mtime: s.mtimeMs, size: s.size }, 0]; } catch (e) { return [null, -2]; } },
  readlink: () => [String(process.pid), 0],
  readdir: (d) => { try { return [fs.readdirSync(d), 0]; } catch (e) { return [[], -2]; } },
  sleep: (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms),
  kill: (pid, sig) => { try { process.kill(pid, sig); } catch (e) { /* уже нет */ } },
  waitpid: () => [0, 0],
  exec: (args, o) => {
    o = o || {};
    if (o.block === false) {
      const c = cp.spawn(args[0], args.slice(1), { stdio: 'ignore', detached: true });
      c.unref();
      return c.pid;
    }
    const r = cp.spawnSync(args[0], args.slice(1), { stdio: [o.stdin ?? 'ignore', o.stdout ?? 'inherit', o.stderr ?? 'inherit'] });
    return r.status === null ? 127 : r.status;
  }
};
void fds;
globalThis.std = std;
globalThis.os = os;
globalThis.scriptArgs = ['router.js'].concat(process.argv.slice(2));
const src = path.join(__dirname, '..', 'router', 'files', 'usr', 'share', 'netline', 'router.js');
vm.runInThisContext(fs.readFileSync(src, 'utf8'), { filename: src });
