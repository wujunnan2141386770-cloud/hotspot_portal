#!/bin/bash
# 打包 KernelSU / Magisk 模块 zip：dist/hotspot_portal-<版本>.zip
# 注意：/sdcard 是 FUSE，chmod 不生效，必须复制到临时目录再授权、打包。
set -e
cd "$(dirname "$0")"

VER=$(grep '^version=' module/module.prop | cut -d= -f2)
OUT="$PWD/dist/hotspot_portal-${VER}.zip"
mkdir -p dist
rm -f "$OUT"

TMP=$(mktemp -d "${TMPDIR:-/tmp}/hpbuild.XXXXXX")
trap 'rm -rf "$TMP"' EXIT

cp -a module/. "$TMP/"
rm -rf "$TMP/__pycache__" "$TMP/run"
rm -f "$TMP"/*.pyc "$TMP"/*.log
find "$TMP" -type d -exec chmod 755 {} +
find "$TMP" -type f -exec chmod 644 {} +
chmod 755 "$TMP"/*.sh "$TMP"/portal.py 2>/dev/null || true

( cd "$TMP" && zip -qr "$OUT" . )

echo "已生成 dist/hotspot_portal-${VER}.zip"
unzip -l "$OUT"
