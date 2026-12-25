#!/bin/bash
set -eu
p=$(dirname "$0")
bash "$p/../payload-reader-lifetime/run.sh"
for build in a b; do
  out=work/i3921/equal-$build
  python3 -B "$p/wake.py" "$out/rows" > "$out/miss"
  cmp "$out/miss" "$p/offline.log"
done
