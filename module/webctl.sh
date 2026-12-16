#!/system/bin/sh
# KernelSU WebUI 后端：所有操作转给 portal.py --ctl，输出 JSON。
BASE=$(cd "$(dirname "$0")" && pwd)
. "$BASE/common.sh"

if [ -z "$PY" ]; then
    echo '{"ok":false,"msg":"找不到 python3（请先安装 Termux 的 python 或 DSH）"}'
    exit 1
fi

exec "$PY" "$BASE/portal.py" --ctl "$@"
