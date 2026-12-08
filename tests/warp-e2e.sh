#!/usr/bin/env bash
# Cloudflare WARP и «Обход блокировок» по-настоящему: регистрация, настоящие ядра и сеть (Linux, CI).
#   bash tests/warp-e2e.sh
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
. "$ROOT/cores.env"
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
cd "$W"
curl -fsSL --retry 5 -o sb.tgz "https://github.com/SagerNet/sing-box/releases/download/v$SING_BOX_VERSION/sing-box-$SING_BOX_VERSION-linux-amd64-musl.tar.gz"
curl -fsSL --retry 5 -o x.zip "https://github.com/XTLS/Xray-core/releases/download/v$XRAY_VERSION/Xray-linux-64.zip"
curl -fsSL --retry 5 -o u.zip "https://github.com/Diniboy1123/usque/releases/download/v$USQUE_VERSION/usque_${USQUE_VERSION}_linux_amd64.zip"
mkdir sb x u && tar -xzf sb.tgz -C sb && unzip -q x.zip -d x && unzip -q u.zip -d u
SB="$(echo "$W"/sb/*/sing-box)"
"$SB" version | head -1; "$W/x/xray" version | head -1; "$W/u/usque" version 2>&1 | head -1 || true
bash "$ROOT/tools/fetch-cores.sh" rules "$W/rules" >/dev/null
node "$ROOT/tests/warp-e2e.js" "$SB" "$W/x/xray" "$W/u/usque" "$W/rules"
