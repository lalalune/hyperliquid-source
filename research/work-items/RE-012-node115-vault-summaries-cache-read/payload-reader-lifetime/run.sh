#!/bin/bash
set -eu
p=$(dirname "$0")
bash "$p/../equal-count-selection/run.sh"
for build in a b; do
  out=work/i3921/equal-$build
  python3 -B "$p/read.py" "$out/rows" > "$out/lifetime"
  cmp "$out/lifetime" "$p/offline.log"
done
