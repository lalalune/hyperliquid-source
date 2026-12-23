#!/bin/bash
set -eu
p=$(dirname "$0")
bash "$p/../count-return/build.sh"
for i in a b; do
  out=work/i3921/count-$i
  python3 "$p/compute.py" "$out/rows" >"$out/compute"
  cmp "$p/offline.log" "$out/compute"
done
