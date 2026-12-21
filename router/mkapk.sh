#!/bin/sh
# Пакет .apk для OpenWrt 25.12 и новее (apk-tools 3).
#   sh mkapk.sh <stage> <scripts> <версия> <файл.apk> <описание>
# Упаковщик — переменная APK_MKPKG (по умолчанию apk из PATH). В самой OpenWrt apk собран без mkpkg,
# поэтому в сборке на GitHub он собирается из исходников: router/build-apk-tools.sh.
# Файлы в <stage> должны принадлежать root (в сборке — sudo chown 0:0).
set -e
ST="$1"; SC="$2"; VER="$3"; OUT="$4"; DESC="$5"
"${APK_MKPKG:-apk}" mkpkg \
	--no-xattrs \
	--info "name:luci-app-netline" \
	--info "version:$VER-r1" \
	--info "description:$DESC" \
	--info "arch:noarch" \
	--info "license:MIT" \
	--info "origin:luci-app-netline" \
	--info "url:https://github.com/uproxe/NetLineVPN" \
	--info "depends:kmod-tun curl ca-bundle" \
	--script "pre-install:$SC/preinst" \
	--script "pre-upgrade:$SC/preinst" \
	--script "post-install:$SC/postinst" \
	--script "post-upgrade:$SC/postinst" \
	--script "pre-deinstall:$SC/prerm" \
	--files "$ST" \
	--output "$OUT"
