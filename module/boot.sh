#!/system/bin/sh
# 开机等待器：service.sh 可能在解锁前执行。
# 1) 先等 /sdcard（FUSE，解锁后才挂载）可写，否则日志和配置都写丢、portal.py 还会回退到模块目录；
# 2) 再等 python3 可读；
# 3) 最后拉起 start.sh。
BASE=$(cd "$(dirname "$0")" && pwd)
. "$BASE/common.sh"

# 早期 /sdcard 不可写，日志必须也写这里（root 分区，开机即存在）
BOOTLOG="$BASE/boot.log"
logb() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') [boot] $*" >> "$BOOTLOG" 2>/dev/null
    echo "$(date '+%Y-%m-%d %H:%M:%S') [boot] $*" >> "$LOG" 2>/dev/null
}

alive() {
    [ -n "$1" ] && [ -d "/proc/$1" ] && kill -0 "$1" 2>/dev/null \
        && tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | grep -q "portal.py"
}

if [ -f "$RUN/supervisor.pid" ]; then
    SP=$(cat "$RUN/supervisor.pid" 2>/dev/null)
    if alive "$SP"; then
        logb "已在运行 (supervisor pid=$SP)，跳过"
        exit 0
    fi
fi

logb "启动，等待存储可写 (DATA=$DATA)"
i=0
while :; do
    if mkdir -p "$DATA" "$RUN" 2>/dev/null && [ -w "$DATA" ]; then
        break
    fi
    i=$((i + 1))
    if [ $i -ge 1800 ]; then
        logb "等待存储超时（设备未解锁？），放弃"
        exit 0
    fi
    sleep 2
done
logb "存储已就绪"

logb "等待 python3 就绪（解锁前 /data/data 不可读）"
i=0
while [ -z "$(find_python)" ]; do
    i=$((i + 1))
    if [ $i -ge 1800 ]; then
        logb "等待 python3 超时，放弃"
        exit 0
    fi
    sleep 2
done
logb "python3 已可用，拉起守护进程"
"$BASE/start.sh" >> "$LOG" 2>&1
logb "start.sh 返回 rc=$?"
