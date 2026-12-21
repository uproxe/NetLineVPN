#!/usr/bin/env bash
# Сборка .apk и проверка версии для роутера в настоящей OpenWrt (корневая система x86-64) на машине GitHub.
#   bash router/ci.sh <папка с результатом router/build.sh> <папка с ядрами (router/fetch-cores.sh)>
# Что проверяется:
#   OpenWrt 25.12: установка .apk, страница и команды, конфигурации принимает ядро, затем VPN по-настоящему
#   в отдельном сетевом пространстве («роутер»): свой сервер (Shadowsocks), «Обход блокировок» и Cloudflare WARP —
#   с перехватом трафика самого роутера и устройства в его сети (TUN + nftables) и вспомогательными ядрами мимо VPN.
#   OpenWrt 24.10: установка .ipk и сборка конфигурации.
set -euo pipefail
OUT="$(realpath "$1")"; CORES="$(realpath "$2")"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VER="$(cat "$ROOT/VERSION")"
WRT25="${WRT25:-25.12.4}"; WRT24="${WRT24:-24.10.5}"
W="$(mktemp -d)"
FAIL=0
ok() { echo "✓ $*"; }
bad() { echo "::error::$*"; FAIL=1; }

rootfs() {   # <версия> <папка>
  curl -fsSL --retry 5 -o "$W/r.tgz" "https://downloads.openwrt.org/releases/$1/targets/x86/64/openwrt-$1-x86-64-rootfs.tar.gz"
  sudo mkdir -p "$2"; sudo tar -xzf "$W/r.tgz" -C "$2"; rm -f "$W/r.tgz"
  for d in proc sys dev; do sudo mount --rbind "/$d" "$2/$d"; sudo mount --make-rslave "$2/$d"; done
  sudo mkdir -p "$2/tmp/run" "$2/tmp/lock"
  echo "nameserver 1.1.1.1" | sudo tee "$2/tmp/resolv.conf" >/dev/null
  sudo ln -sf /tmp/resolv.conf "$2/etc/resolv.conf"
}
cleanup() {
  sudo ip netns del nlclient 2>/dev/null || true
  sudo ip netns del nlrouter 2>/dev/null || true
  sudo pkill -f 'netline-core run|netline-warp -c' 2>/dev/null || true
  for r in "$W/r25" "$W/r24"; do for d in dev sys proc; do sudo umount -R "$r/$d" 2>/dev/null || true; done; done
}
trap cleanup EXIT
in25() { sudo chroot "$W/r25" /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$@"; }
in24() { sudo chroot "$W/r24" /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$@"; }

# ───────── OpenWrt 25.12: пакеты .apk ─────────
rootfs "$WRT25" "$W/r25"
DESC="$(cat "$OUT/description")"
MK="${APK_MKPKG:?нужен упаковщик apk: router/build-apk-tools.sh}"
for A in aarch64 x86_64; do
  sudo rm -rf "$W/pk"; mkdir -p "$W/pk"
  cp -r "$OUT/stage-$A" "$W/pk/stage"; cp -r "$OUT/scripts-$A" "$W/pk/scripts"
  sudo chown -R 0:0 "$W/pk/stage" "$W/pk/scripts"
  F="$OUT/luci-app-netline-$VER-r1-$A.apk"
  sudo env APK_MKPKG="$MK" sh "$ROOT/router/mkapk.sh" "$W/pk/stage" "$W/pk/scripts" "$VER" "$F" "$DESC"
  sudo chown "$(id -u):$(id -g)" "$F"
  sudo cp "$F" "$W/r25/tmp/"
  ok "пакет .apk для $A: $(du -h "$F" | cut -f1)"
done
sudo rm -rf "$W/pk"
in25 apk --version || true
sudo cp "$ROOT/router/install.sh" "$W/r25/tmp/install.sh"
in25 env NETLINE_PKG="/tmp/luci-app-netline-$VER-r1-x86_64.apk" sh /tmp/install.sh || bad "установка .apk (router/install.sh) не прошла"
in25 apk info -e luci-app-netline >/dev/null && ok "установлен в OpenWrt $WRT25 (вместе с kmod-tun, curl)"
in25 grep -q '^netline:' /etc/passwd && ok "создан пользователь netline" || bad "нет пользователя netline"
in25 grep -q 'netline cron' /etc/crontabs/root && ok "обновление подписок в cron" || bad "нет задания cron"
in25 test -f /www/luci-static/resources/view/netline/main.js && in25 test -f /usr/share/luci/menu.d/luci-app-netline.json && ok "страница LuCI на месте"
# архитектура проверяется до установки: пакет для aarch64 на x86-64 не ставится
sudo cp "$OUT/scripts-aarch64/preinst" "$W/r25/tmp/preinst-aarch64"
if in25 sh /tmp/preinst-aarch64 >/dev/null 2>&1; then bad "проверка архитектуры пропустила чужой пакет"; else ok "пакет для другой архитектуры отклоняется"; fi
# страница: синтаксис (LuCI оборачивает файл в функцию)
node -e "new Function(require('fs').readFileSync('$W/r25/www/luci-static/resources/view/netline/main.js','utf8'))" && ok "страница LuCI: синтаксис"

N() { in25 /usr/bin/netline "$@"; }
N state | grep -q '"version":"'"$VER"'"' && ok "netline state (QuickJS) отвечает" || bad "netline state: $(N state 2>&1 | head -c 300)"

# ───────── «сервер» на машине сборки и отдельное сетевое пространство «роутер» ─────────
SB="$CORES/x86_64/netline-core"
SSPASS="$(head -c 16 /dev/urandom | base64)"
cat > "$W/ss-server.json" <<EOF
{"log":{"level":"info"},"inbounds":[{"type":"shadowsocks","listen":"10.9.0.1","listen_port":8388,"method":"2022-blake3-aes-128-gcm","password":"$SSPASS"}],
 "outbounds":[{"type":"direct"}]}
EOF
sudo ip netns add nlrouter
sudo ip link add nlv0 type veth peer name nlv1
sudo ip link set nlv1 netns nlrouter
sudo ip addr add 10.9.0.1/24 dev nlv0; sudo ip link set nlv0 up
sudo ip -n nlrouter addr add 10.9.0.2/24 dev nlv1; sudo ip -n nlrouter link set nlv1 up; sudo ip -n nlrouter link set lo up
sudo ip -n nlrouter route add default via 10.9.0.1
sudo sysctl -qw net.ipv4.ip_forward=1
sudo iptables -t nat -A POSTROUTING -s 10.9.0.0/24 -j MASQUERADE
sudo iptables -I FORWARD -s 10.9.0.0/24 -j ACCEPT; sudo iptables -I FORWARD -d 10.9.0.0/24 -j ACCEPT
"$SB" run -c "$W/ss-server.json" > "$W/ss-server.log" 2>&1 &
sleep 1
# «телефон» в домашней сети роутера: 192.168.50.2, шлюз — роутер 192.168.50.1
sudo ip netns add nlclient
sudo ip link add nlc0 type veth peer name nlc1
sudo ip link set nlc0 netns nlrouter; sudo ip link set nlc1 netns nlclient
sudo ip -n nlrouter addr add 192.168.50.1/24 dev nlc0; sudo ip -n nlrouter link set nlc0 up
sudo ip -n nlclient addr add 192.168.50.2/24 dev nlc1; sudo ip -n nlclient link set nlc1 up; sudo ip -n nlclient link set lo up
sudo ip -n nlclient route add default via 192.168.50.1
sudo ip netns exec nlrouter sysctl -qw net.ipv4.ip_forward=1
CFIP="$(getent ahostsv4 www.cloudflare.com | awk 'NR==1 {print $1}')"
inr() { sudo ip netns exec nlrouter chroot "$W/r25" /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$@"; }

# как /etc/init.d/netline: собрать настройки и запустить ядра (procd в chroot нет)
start_vpn() {
  inr /usr/bin/netline prepare > "$W/prep.json" || { bad "prepare: $(cat "$W/prep.json")"; return 1; }
  # shellcheck disable=SC1091
  . <(sudo cat "$W/r25/tmp/run/netline/env")
  if [ -n "$NL_WARP_PORT" ]; then
    sudo ip netns exec nlrouter chroot --userspec=5567:5567 "$W/r25" /usr/libexec/netline/netline-warp -c /var/run/netline/warp.json socks \
      -b 127.0.0.1 -p "$NL_WARP_PORT" -u "$NL_USER" -w "$NL_PASS" ${NL_WARP_H2:+--http2} > "$W/warp.log" 2>&1 &
    sleep 1
  fi
  inr /usr/libexec/netline/netline-core run -c /var/run/netline/singbox.json -D /var/run/netline > "$W/core.log" 2>&1 &
  for _ in $(seq 1 50); do sudo ip netns exec nlrouter ss -ltn | grep -q ':20202 ' && { sleep 1; return 0; }; sleep 0.2; done
  bad "ядро не открыло порт проверки"; tail -20 "$W/core.log"; return 1
}
stop_vpn() { sudo pkill -f 'netline-core run -c /var/run/netline' || true; sudo pkill -f 'netline-warp -c' || true; sleep 1; }
# запрос с самого «роутера»: он должен пройти через VPN
probe() { inr curl -sS -m 20 "$@"; }

# 1. Свой сервер (ссылка ss://)
LINK="ss://2022-blake3-aes-128-gcm:$(python3 -c 'import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=""))' "$SSPASS")@10.9.0.1:8388#%D0%A2%D0%B5%D1%81%D1%82"
N add "$LINK" | grep -q '"ok":true' && ok "ссылка добавлена" || bad "netline add"
in25 /usr/bin/netline prepare >/dev/null && in25 /usr/libexec/netline/netline-core check -c /var/run/netline/singbox.json && ok "конфигурацию принимает ядро"
# пока идёт эта проверка, у «роутера» нет прямого выхода в интернет: ответ возможен только через свой сервер
sudo iptables -I FORWARD 1 -s 10.9.0.0/24 -j DROP; sudo iptables -I FORWARD 1 -s 192.168.50.0/24 -j DROP
if start_vpn; then
  inr nft list tables | grep -q sing-box && ok "правила nftables (auto_redirect) созданы" || bad "нет таблицы nftables sing-box"
  SS0=$(grep -c 'inbound connection' "$W/ss-server.log" || true)
  T="$(probe https://www.cloudflare.com/cdn-cgi/trace || true)"
  SS1=$(grep -c 'inbound connection' "$W/ss-server.log" || true)
  if echo "$T" | grep -q '^ip='; then
    ok "трафик роутера идёт через свой сервер ($(echo "$T" | grep '^ip='); соединений на сервере: $SS0 → $SS1)"
  else
    bad "свой сервер: нет ответа: $T"
    echo "--- ядро роутера:"; tail -30 "$W/core.log"; echo "--- сервер:"; tail -20 "$W/ss-server.log"
    inr ip route show table all | head -20; inr ip rule
  fi
  # устройство в сети роутера: веб (TCP — перенаправление nftables) и DNS (UDP — через TUN)
  SS0=$(grep -c 'inbound connection' "$W/ss-server.log" || true)
  T="$(sudo ip netns exec nlclient curl -sS -m 20 --resolve "www.cloudflare.com:443:$CFIP" https://www.cloudflare.com/cdn-cgi/trace || true)"
  SS1=$(grep -c 'inbound connection' "$W/ss-server.log" || true)
  if echo "$T" | grep -q '^ip=' && [ "$SS1" -gt "$SS0" ]; then
    ok "устройство в сети роутера: сайты через свой сервер ($(echo "$T" | grep '^ip='); соединений на сервере: $SS0 → $SS1)"
  else
    bad "устройство в сети роутера: нет ответа через VPN: $T"; tail -20 "$W/core.log"
  fi
  if command -v dig >/dev/null; then
    D="$(sudo ip netns exec nlclient dig +short +time=5 +tries=2 @1.1.1.1 example.com A || true)"
    echo "$D" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' && ok "устройство в сети роутера: DNS работает ($(echo "$D" | head -1))" || bad "устройство в сети роутера: DNS не ответил: $D"
  else
    echo "::warning::нет dig — DNS устройства не проверен"
  fi
  inr /usr/bin/netline boot-check >/dev/null
  S="$(N status)"; echo "$S" | grep -q '"state":"on"' && ok "проверка после подключения: $S" || bad "boot-check: $S"
  stop_vpn
fi
sudo iptables -D FORWARD -s 10.9.0.0/24 -j DROP; sudo iptables -D FORWARD -s 192.168.50.0/24 -j DROP

# 2. Обход блокировок
N select builtin dpi >/dev/null
if start_vpn; then
  C="$(probe -o /dev/null -w '%{http_code}' https://www.youtube.com/generate_204 || true)"
  [ "$C" = "204" ] && ok "обход блокировок: youtube.com → 204" || { bad "обход блокировок: $C"; tail -20 "$W/core.log"; }
  stop_vpn
fi

# 3. Cloudflare WARP: регистрация на «роутере» и подключение (ядро WARP — от пользователя netline, мимо VPN)
N set warpAccepted 1 >/dev/null; N select builtin warp >/dev/null
R="$(N warp-register || true)"
if echo "$R" | grep -q '"ok":true'; then
  ok "WARP зарегистрирован"
  for V in h3 h2; do
    echo "$V" | sudo tee "$W/r25/tmp/run/netline/variant" >/dev/null
    if start_vpn; then
      T="$(probe https://www.cloudflare.com/cdn-cgi/trace || true)"
      if echo "$T" | grep -q '^warp=on'; then ok "WARP ($V): трафик роутера идёт через Cloudflare WARP"; else echo "::warning::WARP ($V): $T"; tail -5 "$W/warp.log"; fi
      stop_vpn
    fi
  done
else
  echo "::warning::WARP не зарегистрировался (Cloudflare мог ограничить машины GitHub): $R"
fi

# ───────── OpenWrt 24.10: .ipk ─────────
rootfs "$WRT24" "$W/r24"
sudo cp "$OUT/luci-app-netline_${VER}-r1_x86_64.ipk" "$W/r24/tmp/"
sudo cp "$ROOT/router/install.sh" "$W/r24/tmp/install.sh"
in24 env NETLINE_PKG="/tmp/luci-app-netline_${VER}-r1_x86_64.ipk" sh /tmp/install.sh >/dev/null || bad "установка .ipk (router/install.sh) не прошла"
in24 /usr/bin/netline add "$LINK" | grep -q '"ok":true' && in24 /usr/bin/netline prepare >/dev/null && \
  in24 /usr/libexec/netline/netline-core check -c /var/run/netline/singbox.json && ok "OpenWrt $WRT24: .ipk установлен, конфигурация собрана"

[ "$FAIL" = 0 ] && echo "Все проверки роутера пройдены" || exit 1
