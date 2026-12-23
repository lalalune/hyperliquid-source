#!/bin/bash
set -eu
p=$(dirname "$0")
mkdir -p work/i3921
for i in a b; do
  out=work/i3921/layout-$i
  rustc +1.95.0 --edition=2021 -O "$p/layout.rs" -o "$out"
  "$out" >"$out.rows"
  python3 "$p/layout.py" "$out.rows" >"$out.log"
  cmp "$p/offline.log" "$out.log"
done
