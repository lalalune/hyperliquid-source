#!/bin/bash
set -eu
p=$(dirname "$0")
bash "$p/../wake-clock/run.sh"
for build in a b; do
  out=work/i3921/equal-$build
  python3 -B "$p/provider.py" "$out/rows" "$out/clock" > "$out/provider"
  cmp "$out/provider" "$p/offline.log"
done
