#!/system/bin/sh
# 监督器：portal.py 退出后自动重启。
BASE=$(cd "$(dirname "$0")" && pwd)
. "$BASE/common.sh"

if [ -f "$RUN/supervisor.pid" ]; then
    OLD=$(cat "$RUN/supervisor.pid" 2>/dev/null)
    if [ -n "$OLD" ] && [ "$OLD" != "$$" ] && kill -0 "$OLD" 2>/dev/null; then
        echo "$(date '+%Y-%m-%d %H:%M:%S') supervisor already running pid=$OLD" >> "$LOG"
        exit 0
    fi
fi
if [ -z "$PY" ]; then
    echo "$(date '+%Y-%m-%d %H:%M:%S') [supervisor] 找不到 python3" >> "$LOG"
    exit 1
fi
echo $$ > "$RUN/supervisor.pid"
echo "$(date '+%Y-%m-%d %H:%M:%S') [supervisor] python=$PY data=$DATA" >> "$LOG"

while true; do
    "$PY" "$BASE/portal.py" >> "$LOG" 2>&1
    RC=$?
    echo "$(date '+%Y-%m-%d %H:%M:%S') [supervisor] portal.py 退出 rc=$RC，3 秒后重启" >> "$LOG"
    sleep 3
done
