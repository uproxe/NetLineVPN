#!/usr/bin/env bash
# Скачивает ядра VPN (sing-box, Xray, usque) и списки сайтов для сборки.
#   bash tools/fetch-cores.sh windows-x64 | linux-x64 | macos-universal | android-arm64 | rules <папка>
# Версии — в cores.env. Ядра кладутся туда, где их ждёт сборка (desktop/binaries, android/app/src/main/jniLibs)
# под нейтральными именами: netline-core (sing-box), netline-helper (Xray) и netline-warp (usque, Cloudflare WARP).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=/dev/null
. "$ROOT/cores.env"
TARGET="${1:?укажите систему}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
SB="https://github.com/SagerNet/sing-box/releases/download/v$SING_BOX_VERSION"
XR="https://github.com/XTLS/Xray-core/releases/download/v$XRAY_VERSION"
UQ="https://github.com/Diniboy1123/usque/releases/download/v$USQUE_VERSION"
BIN="$ROOT/desktop/binaries"

dl() { echo "    $1"; curl -fsSL --retry 5 --retry-delay 3 -o "$2" "$1"; }
# распаковка zip: unzip, а где его нет (на машинах GitHub с Windows) — 7-Zip или Python
unz() {   # <архив> <папка>
  mkdir -p "$2"
  if command -v unzip >/dev/null 2>&1; then unzip -qo "$1" -d "$2"
  elif command -v 7z >/dev/null 2>&1; then
    if command -v cygpath >/dev/null 2>&1; then 7z x -y -bd "-o$(cygpath -w "$2")" "$(cygpath -w "$1")" >/dev/null
    else 7z x -y -bd "-o$2" "$1" >/dev/null; fi
  else
    "$(command -v python3 || command -v python)" -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$1" "$2"
  fi
}

# Xray публикует контрольные суммы в файлах .dgst
xray() {   # <архив> <папка>
  dl "$XR/$1" "$TMP/$1"
  if curl -fsSL --retry 3 -o "$TMP/$1.dgst" "$XR/$1.dgst"; then
    want="$(grep -i '^SHA2-256=' "$TMP/$1.dgst" | head -1 | awk '{print $2}')"
    have="$( (sha256sum "$TMP/$1" 2>/dev/null || shasum -a 256 "$TMP/$1") | awk '{print $1}')"
    [ -z "$want" ] || [ "$want" = "$have" ] || { echo "Контрольная сумма Xray не совпала: $1"; exit 1; }
  fi
  unz "$TMP/$1" "$2"
}
singbox() {   # <архив> <папка>
  dl "$SB/$1" "$TMP/$1"
  mkdir -p "$2"
  case "$1" in *.zip) unz "$TMP/$1" "$2" ;; *) tar -xzf "$TMP/$1" -C "$2" ;; esac
}

# usque публикует общий файл checksums.txt
usque() {   # <система_архитектура> <папка>
  local f="usque_${USQUE_VERSION}_$1.zip"
  dl "$UQ/$f" "$TMP/$f"
  [ -s "$TMP/usque-sums.txt" ] || dl "$UQ/checksums.txt" "$TMP/usque-sums.txt"
  want="$(grep " $f\$" "$TMP/usque-sums.txt" | awk '{print $1}')"
  have="$( (sha256sum "$TMP/$f" 2>/dev/null || shasum -a 256 "$TMP/$f") | awk '{print $1}')"
  [ -n "$want" ] && [ "$want" = "$have" ] || { echo "Контрольная сумма usque не совпала: $f"; exit 1; }
  unz "$TMP/$f" "$2"
}

rules() {   # <папка>
  mkdir -p "$1"
  dl https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs "$1/geoip-ru.srs"
  dl https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs "$1/geosite-category-ru.srs"
  # для «Обхода блокировок»: заблокированные в России сайты и YouTube (обновляются каждые 6 часов)
  local RF=https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/sing-box/rule-set-geosite
  dl "$RF/geosite-ru-blocked.srs" "$1/geosite-ru-blocked.srs"
  dl "$RF/geosite-youtube.srs" "$1/geosite-youtube.srs"
}

echo "==> Ядра для $TARGET: sing-box $SING_BOX_VERSION, Xray $XRAY_VERSION, usque $USQUE_VERSION"
case "$TARGET" in
  windows-x64)
    singbox "sing-box-$SING_BOX_VERSION-windows-amd64.zip" "$TMP/sb"
    xray Xray-windows-64.zip "$TMP/x"
    usque windows_amd64 "$TMP/u"
    mkdir -p "$BIN" "$ROOT/desktop/resources"
    cp "$TMP"/sb/*/sing-box.exe "$BIN/netline-core-x86_64-pc-windows-msvc.exe"
    cp "$TMP"/sb/*/libcronet.dll "$ROOT/desktop/resources/libcronet.dll"
    cp "$TMP/x/xray.exe" "$BIN/netline-helper-x86_64-pc-windows-msvc.exe"
    cp "$TMP/u/usque.exe" "$BIN/netline-warp-x86_64-pc-windows-msvc.exe"
    rules "$ROOT/desktop/resources/rules"
    ;;
  linux-x64)
    # musl: собрано статически, работает на любом дистрибутиве и умеет NaiveProxy без libcronet
    singbox "sing-box-$SING_BOX_VERSION-linux-amd64-musl.tar.gz" "$TMP/sb"
    xray Xray-linux-64.zip "$TMP/x"
    usque linux_amd64 "$TMP/u"
    mkdir -p "$BIN"
    install -m 755 "$TMP"/sb/*/sing-box "$BIN/netline-core-x86_64-unknown-linux-gnu"
    install -m 755 "$TMP/x/xray" "$BIN/netline-helper-x86_64-unknown-linux-gnu"
    install -m 755 "$TMP/u/usque" "$BIN/netline-warp-x86_64-unknown-linux-gnu"
    rules "$ROOT/desktop/resources/rules"
    ;;
  macos-universal)
    singbox "sing-box-$SING_BOX_VERSION-darwin-arm64.tar.gz" "$TMP/sa"
    singbox "sing-box-$SING_BOX_VERSION-darwin-amd64.tar.gz" "$TMP/si"
    xray Xray-macos-arm64-v8a.zip "$TMP/xa"
    xray Xray-macos-64.zip "$TMP/xi"
    usque darwin_arm64 "$TMP/ua"
    usque darwin_amd64 "$TMP/ui"
    mkdir -p "$BIN"
    for n in core helper warp; do
      case $n in
        core) A="$(echo "$TMP"/sa/*/sing-box)"; I="$(echo "$TMP"/si/*/sing-box)" ;;
        helper) A="$TMP/xa/xray"; I="$TMP/xi/xray" ;;
        warp) A="$TMP/ua/usque"; I="$TMP/ui/usque" ;;
      esac
      install -m 755 "$A" "$BIN/netline-$n-aarch64-apple-darwin"
      install -m 755 "$I" "$BIN/netline-$n-x86_64-apple-darwin"
      lipo -create "$A" "$I" -output "$BIN/netline-$n-universal-apple-darwin"
      chmod 755 "$BIN/netline-$n-universal-apple-darwin"
      lipo -info "$BIN/netline-$n-universal-apple-darwin"
    done
    rules "$ROOT/desktop/resources/rules"
    ;;
  android-arm64)
    LIBS="$ROOT/android/app/src/main/jniLibs/arm64-v8a"
    singbox "sing-box-$SING_BOX_VERSION-android-arm64.tar.gz" "$TMP/sb"
    xray Xray-android-arm64-v8a.zip "$TMP/x"
    usque android_arm64 "$TMP/u"
    mkdir -p "$LIBS"
    # Android разрешает запускать программы только из папки библиотек, поэтому имена lib*.so
    install -m 755 "$TMP"/sb/*/sing-box "$LIBS/libnlcore.so"
    install -m 755 "$TMP/x/xray" "$LIBS/libnlhelper.so"
    install -m 755 "$TMP/u/usque" "$LIBS/libnlwarp.so"
    rules "$ROOT/android/app/src/main/assets/rules"
    ;;
  rules)
    rules "${2:?папка}"
    ;;
  *) echo "Неизвестная система: $TARGET"; exit 2 ;;
esac
echo "    готово"
