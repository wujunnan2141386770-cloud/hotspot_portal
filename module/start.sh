#!/system/bin/sh
# 启动门户守护进程（幂等）。
BASE=$(cd "$(dirname "$0")" && pwd)
. "$BASE/common.sh"

# pid 复用保护：重启后 pid 文件里的旧值可能被别的进程占用
is_supervisor() {
    [ -n "$1" ] && [ -d "/proc/$1" ] && kill -0 "$1" 2>/dev/null \
        && tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | grep -q "supervisor.sh"
}
is_portal() {
    [ -n "$1" ] && [ -d "/proc/$1" ] && kill -0 "$1" 2>/dev/null \
        && tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | grep -q "portal.py"
}

if [ -f "$RUN/supervisor.pid" ]; then
    SP=$(cat "$RUN/supervisor.pid" 2>/dev/null)
    if is_supervisor "$SP"; then
        echo "已在运行 (supervisor pid=$SP)"
        exit 0
    fi
fi
[ -n "$PY" ] || { echo "找不到 python3：请安装 Termux 或保持 DSH 应用可用"; exit 1; }

setsid "$BASE/supervisor.sh" >> "$LOG" 2>&1 &

i=0
while [ $i -lt 10 ]; do
    if [ -f "$RUN/portal.pid" ]; then
        PID=$(cat "$RUN/portal.pid" 2>/dev/null)
        if is_portal "$PID"; then
            echo "已启动 (portal pid=$PID，数据目录 $DATA)"
            exit 0
        fi
    fi
    sleep 1
    i=$((i + 1))
done
echo "已拉起 supervisor，portal 尚未就绪，请看 $LOG"
