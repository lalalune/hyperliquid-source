#!/usr/bin/env bash
# Run from the repository root. Cargo's target and temporary directories
# are private. The collector stops at the linker's input list.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
d=$1
mkdir -p "$d"
d=$(cd "$d" && pwd)
export PYTHONDONTWRITEBYTECODE=1
LAYOUT=properties UNITS=16 bash "$p/build.sh" "$d"
LAYOUT=compact UNITS=2 bash "$p/build.sh" "$d"
LAYOUT=guards UNITS=13 bash "$p/build.sh" "$d"
python3 -B "$p/objects.py" "$d" "$d" "$d" > "$d/objects.json"
cmp "$p/objects.json" "$d/objects.json"
echo 'PASS all selected ET_REL bodies, RELAs, CIEs, FDEs, exception bytes and local constants'
