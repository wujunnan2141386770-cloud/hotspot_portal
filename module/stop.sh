#!/system/bin/sh
# 停止守护进程并清理 iptables 规则。
BASE=$(cd "$(dirname "$0")" && pwd)
. "$BASE/common.sh"

# pid 复用保护：只杀确实是我们自己的进程，避免误杀重启后复用同一 pid 的其他进程
is_supervisor() {
    [ -n "$1" ] && [ -d "/proc/$1" ] \
        && tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | grep -q "supervisor.sh"
}
is_portal() {
    [ -n "$1" ] && [ -d "/proc/$1" ] \
        && tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | grep -q "portal.py"
}

# 从 su / ksud 拉起的进程会继承“忽略 SIGTERM”，所以必须先软后硬，
# 否则 stop 静默失败、旧守护进程还活着，start 又会拉起第二个。
kill_wait() {
    p="$1"
    kill "$p" 2>/dev/null
    i=0
    while [ $i -lt 4 ]; do
        kill -0 "$p" 2>/dev/null || return 0
        sleep 1
        i=$((i + 1))
    done
    kill -9 "$p" 2>/dev/null
    sleep 1
    return 0
}

if [ -f "$RUN/supervisor.pid" ]; then
    SP=$(cat "$RUN/supervisor.pid" 2>/dev/null)
    is_supervisor "$SP" && kill_wait "$SP"
fi
if [ -f "$RUN/portal.pid" ]; then
    P=$(cat "$RUN/portal.pid" 2>/dev/null)
    is_portal "$P" && kill_wait "$P"
fi
# 兜底：按 cmdline 找残留（只杀 python / supervisor.sh）
for pid in $(pgrep -f "$BASE/supervisor.sh" 2>/dev/null); do
    [ "$pid" = "$$" ] && continue
    kill_wait "$pid"
done
for pid in $(pgrep -f "$BASE/portal.py" 2>/dev/null); do
    [ "$pid" = "$$" ] && continue
    case "$(cat /proc/$pid/comm 2>/dev/null)" in
        python*) kill_wait "$pid" ;;
    esac
done
rm -f "$RUN/supervisor.pid" "$RUN/portal.pid"

if [ -n "$PY" ]; then
    "$PY" "$BASE/portal.py" --cleanup >/dev/null 2>&1
fi
echo "已停止，规则已清理"
