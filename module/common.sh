#!/system/bin/sh
# 公共函数：被 start/stop/status/boot 引用
BASE=$(cd "$(dirname "$0")" && pwd)

pick_data_dir() {
    if [ -n "$PORTAL_DATA_DIR" ]; then
        echo "$PORTAL_DATA_DIR"
        return
    fi
    if [ -f "$BASE/data_dir" ]; then
        d=$(cat "$BASE/data_dir" 2>/dev/null)
        if [ -n "$d" ]; then
            echo "$d"
            return
        fi
    fi
    echo /storage/emulated/0/HotspotPortal
}

find_python() {
    for p in \
        /data/data/com.dsharnessmobile.shell/files/usr/bin/python3 \
        /data/data/com.termux/files/usr/bin/python3 \
        /system/bin/python3 \
        /usr/bin/python3; do
        if [ -x "$p" ]; then
            echo "$p"
            return
        fi
    done
}

DATA=$(pick_data_dir)
RUN="$DATA/run"
LOG="$DATA/console.log"
PY=$(find_python)
if [ -n "$PY" ]; then
    PREFIX="${PY%/*/*}"
    if [ -d "$PREFIX/lib" ]; then
        export LD_LIBRARY_PATH="$PREFIX/lib"
    fi
fi
export PATH=/system/bin:/system/xbin:/sbin:/vendor/bin:/vendor/xbin:$PATH
mkdir -p "$DATA" "$RUN" 2>/dev/null
