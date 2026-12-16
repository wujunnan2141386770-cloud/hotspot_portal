#!/system/bin/sh
# KernelSU/Magisk 模块启动脚本（late_start service，root）。
# 注意：这里的环境可能是干净的（PATH 不可靠），一律用绝对路径。
export PATH=/system/bin:/system/xbin:/sbin:/vendor/bin:$PATH
MODDIR=${0%/*}
[ -x "$MODDIR/boot.sh" ] || MODDIR=/data/adb/modules/hotspot_portal
[ -x "$MODDIR/boot.sh" ] || exit 0
# 用绝对路径的 setsid，确保脱离到独立会话，不随 ksud 退出被杀
/system/bin/setsid "$MODDIR/boot.sh" </dev/null >/dev/null 2>&1 &
