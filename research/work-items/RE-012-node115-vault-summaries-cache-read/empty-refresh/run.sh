#!/bin/bash
set -eu
p=$(dirname "$0")
bash "$p/../compute-handoff/run.sh"
for i in a b; do
  out=work/i3921/count-$i
  rustc +1.95.0 --edition=2021 -O -L dependency="$out/release/deps" --extern info_api="$out/release/libinfo_api.rlib" "$p/empty.rs" -o "$out/empty"
  "$out/empty" >"$out/old"
  python3 "$p/empty.py" "$out/old" >"$out/replaced"
  cmp "$p/offline.log" "$out/replaced"
done
