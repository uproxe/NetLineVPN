#!/usr/bin/env bash
# Сборка пакета NetLine VPN для роутера (OpenWrt).
#   bash router/build.sh <aarch64|x86_64> <папка с ядрами> <папка со списками сайтов> <папка для результата>
# В папке с ядрами: netline-core (sing-box), netline-warp (usque), qjs (QuickJS-ng) — для этой архитектуры.
# Результат: <результат>/stage-<арх> (файлы пакета), <результат>/scripts-<арх> (скрипты установки)
# и готовый пакет .ipk для OpenWrt 24.10 (opkg). Пакет .apk для OpenWrt 25.12 собирает router/mkapk.sh
# программой apk из самой OpenWrt.
set -euo pipefail
ARCH="$1"; CORES="$2"; RULES="$3"; OUT="$4"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VER="$(cat "$ROOT/VERSION")"
ST="$OUT/stage-$ARCH"; SC="$OUT/scripts-$ARCH"
rm -rf "$ST" "$SC"; mkdir -p "$ST" "$SC"

cp -a "$ROOT/router/files/." "$ST/"
S="$ST/usr/share/netline"
for f in links config warp diag; do install -m 644 "$ROOT/ui/lib/$f.js" "$S/$f.js"; done
echo "$VER" > "$S/VERSION"
install -m 644 "$ROOT/desktop/resources/LICENSES.txt" "$S/LICENSES.txt"
mkdir -p "$S/rules"
for f in geoip-ru geosite-category-ru geosite-ru-blocked geosite-youtube; do install -m 644 "$RULES/$f.srs" "$S/rules/$f.srs"; done
mkdir -p "$ST/usr/libexec/netline"
for f in netline-core netline-warp qjs; do install -m 755 "$CORES/$f" "$ST/usr/libexec/netline/$f"; done
mkdir -p "$ST/www/luci-static/resources/netline/flags"
cp "$ROOT"/ui/flags/*.svg "$ST/www/luci-static/resources/netline/flags/"
chmod 755 "$ST/etc/init.d/netline" "$ST/usr/bin/netline"
find "$ST" -type d -exec chmod 755 {} +

for s in preinst postinst prerm; do sed "s/@ARCH@/$ARCH/" "$ROOT/router/scripts/$s" > "$SC/$s"; chmod 755 "$SC/$s"; done

SIZE=$(du -sk "$ST" | cut -f1)
DESC="NetLine VPN для роутера: VLESS и подписки, Cloudflare WARP и обход блокировок для всей сети"

# ───── .ipk (OpenWrt 24.10 и старше) ─────
T="$(mktemp -d)"
cat > "$T/control" <<EOF
Package: luci-app-netline
Version: $VER-r1
Depends: libc, kmod-tun, curl, ca-bundle
Source: https://github.com/uproxe/NetLineVPN
SourceName: luci-app-netline
License: MIT
Section: luci
Architecture: all
Installed-Size: $((SIZE * 1024))
Description: $DESC
EOF
cp "$SC/preinst" "$SC/postinst" "$SC/prerm" "$T/"
echo "2.0" > "$T/debian-binary"
(cd "$T" && tar --owner=0 --group=0 --numeric-owner -czf control.tar.gz ./control ./preinst ./postinst ./prerm)
(cd "$ST" && tar --owner=0 --group=0 --numeric-owner --sort=name -czf "$T/data.tar.gz" .)
mkdir -p "$OUT"
(cd "$T" && tar --owner=0 --group=0 --numeric-owner -czf "$OUT/luci-app-netline_${VER}-r1_${ARCH}.ipk" ./debian-binary ./data.tar.gz ./control.tar.gz)
rm -rf "$T"
echo "$DESC" > "$OUT/description"
echo "Готово: $OUT/luci-app-netline_${VER}-r1_${ARCH}.ipk ($(du -h "$OUT/luci-app-netline_${VER}-r1_${ARCH}.ipk" | cut -f1)), файлы: ${SIZE} КБ"
