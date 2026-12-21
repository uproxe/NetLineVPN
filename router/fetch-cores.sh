#!/usr/bin/env bash
# Ядра для версии роутера: sing-box и usque собираются из исходников (Go) только с нужными возможностями —
# готовые сборки sing-box для Linux весят около 90 МБ, а у роутера мало флеш-памяти. QuickJS-ng — готовый.
#   bash router/fetch-cores.sh <папка>   → <папка>/aarch64 и <папка>/x86_64: netline-core, netline-warp, qjs
# Нужен Go версии, которую требует sing-box (сейчас 1.25).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
. "$ROOT/cores.env"
OUT="$1"
SRC="$(mktemp -d)"
trap 'rm -rf "$SRC"' EXIT

# возможности sing-box: TUN (gvisor), QUIC (Hysteria2, TUIC), WireGuard, uTLS/REALITY, OpenVPN, OpenConnect, Clash API
SB_TAGS="with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api,with_openvpn,with_openconnect,badlinkname,tfogo_checklinkname0"
git clone -q --depth 1 -b "v$SING_BOX_VERSION" https://github.com/SagerNet/sing-box "$SRC/sing-box"
git clone -q --depth 1 -b "v$USQUE_VERSION" https://github.com/Diniboy1123/usque "$SRC/usque"

for A in aarch64 x86_64; do
  case $A in aarch64) GA=arm64; QA=aarch64; QS="$QJS_SHA256_AARCH64" ;; x86_64) GA=amd64; QA=x86_64; QS="$QJS_SHA256_X86_64" ;; esac
  D="$OUT/$A"; mkdir -p "$D"
  echo "==> $A: sing-box $SING_BOX_VERSION"
  (cd "$SRC/sing-box" && CGO_ENABLED=0 GOOS=linux GOARCH=$GA go build -trimpath -tags "$SB_TAGS" \
    -ldflags "-X 'github.com/sagernet/sing-box/constant.Version=$SING_BOX_VERSION' $(cat release/LDFLAGS) -s -w -buildid=" \
    -o "$D/netline-core" ./cmd/sing-box)
  echo "==> $A: usque $USQUE_VERSION"
  (cd "$SRC/usque" && CGO_ENABLED=0 GOOS=linux GOARCH=$GA go build -trimpath -ldflags "-s -w -buildid=" -o "$D/netline-warp" .)
  echo "==> $A: QuickJS-ng $QJS_VERSION"
  curl -fsSL --retry 5 -o "$D/qjs" "https://github.com/quickjs-ng/quickjs/releases/download/v$QJS_VERSION/qjs-linux-$QA"
  echo "$QS  $D/qjs" | sha256sum -c -
  chmod 755 "$D"/*
  ls -la "$D"
done
