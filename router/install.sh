#!/bin/sh
# Установка и обновление NetLine VPN на роутере с OpenWrt одной командой (в терминале роутера):
#   wget -qO /tmp/nl.sh https://raw.githubusercontent.com/uproxe/NetLineVPN/main/router/install.sh && sh /tmp/nl.sh
# Сам выбирает пакет: .apk для OpenWrt 25.12 и новее, .ipk для 24.10.
# NETLINE_PKG=/путь/к/пакету — поставить уже скачанный файл (так проверяется в сборке).
set -e
REPO=uproxe/NetLineVPN
die() { echo "Ошибка: $*" >&2; exit 1; }

if command -v apk >/dev/null 2>&1; then EXT=apk
elif command -v opkg >/dev/null 2>&1; then EXT=ipk
else die "не найден ни apk, ни opkg. Это точно OpenWrt?"; fi

FREE=$(df -k /overlay 2>/dev/null | awk 'NR==2 {print $4}')
if [ -n "$FREE" ] && [ "$FREE" -lt 40000 ]; then
	echo "Внимание: свободно $((FREE / 1024)) МБ флеш-памяти, а программе нужно около 35–40 МБ."
	echo "Если установка не пройдёт, удалите то, чем не пользуетесь (например, v2rayA или SSClash)."
fi

PKG="$NETLINE_PKG"
if [ -z "$PKG" ]; then
	A=$(uname -m)
	[ "$A" = aarch64 ] || die "пакет есть только для роутеров на процессорах aarch64, а у этого $A"
	echo "Ищу последнюю версию…"
	URL=$(wget -qO- "https://api.github.com/repos/$REPO/releases/latest" | tr ',' '\n' |
		sed -n "s#.*\"browser_download_url\": *\"\(https://[^\"]*-router-$A\.$EXT\)\".*#\1#p" | head -n 1)
	[ -n "$URL" ] || die "не удалось узнать последнюю версию на GitHub. Проверьте интернет на роутере"
	PKG=/tmp/netline.$EXT
	echo "Скачиваю ${URL##*/}…"
	wget -qO "$PKG" "$URL" || { rm -f "$PKG"; die "не удалось скачать пакет"; }
fi

echo "Устанавливаю…"
if [ $EXT = apk ]; then
	apk update >/dev/null 2>&1 || echo "Внимание: каталог пакетов OpenWrt не обновился, пробую так"
	apk add --allow-untrusted "$PKG"
else
	opkg update >/dev/null 2>&1 || echo "Внимание: каталог пакетов OpenWrt не обновился, пробую так"
	opkg install "$PKG"
fi
[ -n "$NETLINE_PKG" ] || rm -f "$PKG"
echo
echo "Готово. Откройте в веб-интерфейсе роутера: Службы → NetLine VPN (если пункта нет — обновите страницу)."
