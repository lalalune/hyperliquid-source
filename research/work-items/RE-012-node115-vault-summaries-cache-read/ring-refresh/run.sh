#!/bin/bash
set -eu
p=$(dirname "$0")
bash "$p/../count-return/build.sh"
for i in a b; do
  out=work/i3921/count-$i
  rustc +1.95.0 --edition=2021 -O -L dependency="$out/release/deps" --extern info_api="$out/release/libinfo_api.rlib" "$p/../populated-refresh/refresh.rs" -o "$out/ring"
  "$out/ring" >"$out/ring.rows"
  python3 "$p/ring.py" "$out/ring.rows" >"$out/ring.log"
  cmp "$p/offline.log" "$out/ring.log"
done
