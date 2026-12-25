#!/bin/bash
set -euo pipefail
here=$(dirname "$0")
root=$(mktemp -d work/paired.XXXXXXXX)
for i in 1 2; do
    mkdir "$root/$i"
    ln -s "$(realpath "${!i}/paired")" "$root/$i/ordinary"
done
for path in syntax-failures syntax-hook; do
    python3 -B "$here/../$path/replay.py" "$root/1" "$root/2" > "$root/$path.log"
    grep -E '^(writer |PASS |caller )' "$root/$path.log"
    tail -1 "$root/$path.log" | grep -v '^PASS ' || true
done
python3 -B "$here/check.py" "$1" "$2"
