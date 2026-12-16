#!/system/bin/sh
# 卸载：停止进程、移除开机自启、删除部署目录（保留源码目录不动）。
BASE=/data/adb/hotspot_portal
[ "$(id -u)" = "0" ] || { echo "请用 root 运行"; exit 1; }

[ -x "$BASE/stop.sh" ] && "$BASE/stop.sh"

rm -f /data/adb/service.d/99hotspot_portal.sh

if [ "$BASE" = "/data/adb/hotspot_portal" ]; then
    rm -rf "$BASE"
    echo "已删除 $BASE"
else
    echo "路径异常，未删除: $BASE"
    exit 1
fi
