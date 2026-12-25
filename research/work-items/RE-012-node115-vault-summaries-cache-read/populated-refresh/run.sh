#!/bin/bash
set -eu
p=$(dirname "$0")
bash "$p/../count-return/build.sh"
for i in a b; do
  out=work/i3921/count-$i
  rustc +1.95.0 --edition=2021 -O -L dependency="$out/release/deps" --extern info_api="$out/release/libinfo_api.rlib" "$p/refresh.rs" -o "$out/refresh"
  "$out/refresh" >"$out/populated"
  python3 "$p/refresh.py" "$out/populated" >"$out/updated"
  cmp "$p/offline.log" "$out/updated"
done
