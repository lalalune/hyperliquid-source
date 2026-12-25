#!/usr/bin/env bash
# Reinstantiate ordinary and fixed 22-slot compiler evidence in a fresh directory.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
bash "$p/build.sh" "$1"
o=$(cd "$1" && pwd)
python3 -B "$p/capture.py" "$o" --record
cmp "$p/objects.json" "$o/objects.json"
for n in '' 0 1 2 3 4 5 6 7; do
    python3 -B "$p/sweep.py" "$o/legacy$n" "$o/legacy$n.pie" "${n:-default}"
done > "$o/baseline.log"
cmp "$p/baseline.log" "$o/baseline.log"
for name in full slots retained rank siblings;do bash "$p/$name.sh" "$o";done
for script in layout diff_link frames;do python3 -B "$p/$script.py" "$o" --record;done
for name in layout allocated frames;do cmp "$p/$name.json" "$o/$name.json";done
echo 'PASS original and relocated compiler exports'
