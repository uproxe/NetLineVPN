#!/usr/bin/env bash
# Сборка apk-tools (упаковщик .apk) на машине сборки — так же, как это делает сборка самой OpenWrt.
#   bash router/build-apk-tools.sh <папка>
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
. "$ROOT/cores.env"
D="$1"
rm -rf "$D"
git clone -q --depth 1 -b "v$APK_TOOLS_VERSION" https://github.com/alpinelinux/apk-tools "$D"
cd "$D"
meson setup build -Dlua=disabled -Ddocs=disabled -Dhelp=disabled -Dpython=disabled -Dtests=disabled \
  -Dzstd=disabled -Durl_backend=wget >/dev/null
ninja -C build src/apk >/dev/null
build/src/apk --version
