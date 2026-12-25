#!/bin/bash
set -eu
p=$(dirname "$0")
mkdir -p work/i3921
for i in a b; do
  out=work/i3921/order-$i
  rustc +1.95.0 --edition=2021 -O "$p/order.rs" -o "$out"
  "$out" 0 1 11 16 112 226 752 >"$out.bin"
  python3 "$p/tree.py" "$out.bin" >"$out.log"
  cmp "$p/offline.log" "$out.log"
done
