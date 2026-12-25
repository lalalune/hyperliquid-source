#!/bin/bash
set -eu
p=$(dirname "$0")
bash "$p/../wake-bucket-miss/run.sh"
for build in a b; do
  out=work/i3921/equal-$build
  python3 -B "$p/match.py" "$out/rows" > "$out/match"
  cmp "$out/match" "$p/offline.log"
done
