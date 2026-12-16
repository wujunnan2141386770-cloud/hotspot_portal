#!/system/bin/sh
# 模块卸载时清理：停进程、删 iptables 规则（数据目录保留）。
MODDIR=${0%/*}
[ -x "$MODDIR/stop.sh" ] && "$MODDIR/stop.sh" >/dev/null 2>&1
exit 0
