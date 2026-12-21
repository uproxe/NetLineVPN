#!/bin/sh
# Пакет .apk для OpenWrt 25.12 и новее. Запускается внутри OpenWrt (там есть apk 3 с командой mkpkg),
# в сборке на GitHub — в chroot с корневой системой OpenWrt.
#   sh mkapk.sh <stage> <scripts> <версия> <файл.apk> <описание>
set -e
ST="$1"; SC="$2"; VER="$3"; OUT="$4"; DESC="$5"
apk mkpkg \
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
