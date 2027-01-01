#!/system/bin/sh
# 开发用：免重启把模块目录同步到 /data/adb/modules/hotspot_portal 并启动。
# 正式安装请用 build.sh 生成的 zip 在 KernelSU/Magisk 里刷入。
set -e
BASE=$(cd "$(dirname "$0")" && pwd)
DST=/data/adb/modules/hotspot_portal

[ "$(id -u)" = "0" ] || { echo "请用 root 运行"; exit 1; }

mkdir -p "$DST"
cp -f "$BASE"/module/*.sh "$BASE"/module/module.prop "$BASE"/module/config.example.json "$BASE"/module/termux-api.apk "$DST"/
cp -f "$BASE"/module/portal.py "$DST"/
mkdir -p "$DST/webroot"
cp -f "$BASE"/module/webroot/* "$DST"/webroot/
chmod 755 "$DST"/*.sh
chmod 644 "$DST"/portal.py "$DST"/module.prop "$DST"/config.example.json

"$DST/stop.sh" >/dev/null 2>&1 || true
"$DST/start.sh"
echo "数据目录：/storage/emulated/0/HotspotPortal（首次启动自动生成 config.json）"
