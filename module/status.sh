#!/system/bin/sh
BASE=$(cd "$(dirname "$0")" && pwd)
. "$BASE/common.sh"
if [ -z "$PY" ]; then
    echo "找不到 python3"
    exit 1
fi
exec "$PY" "$BASE/portal.py" --status
