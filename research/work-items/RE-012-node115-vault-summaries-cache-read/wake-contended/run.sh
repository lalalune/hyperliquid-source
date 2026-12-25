#!/bin/bash
set -eu
p=$(dirname "$0")
bash "$p/../wake-first-match/run.sh"
for build in a b; do
  out=work/i3921/equal-$build
  python3 -B "$p/release.py" "$out/rows" > "$out/release.log"
  cmp "$out/release.log" "$p/offline.log"
done
