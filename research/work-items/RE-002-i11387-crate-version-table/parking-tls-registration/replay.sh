#!/bin/bash
set -eu
q=$(dirname "$0")
for n in a b; do
    python3 -B "$q/compare.py" "$1/$n" >"$1/tls-$n"
    sed -E 's/^path 0x[0-9a-f]+ /path VA /;s/17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?/HASH/g;s/anon\.[0-9a-f]{32}\.([0-9]+)\.llvm\.[0-9]+/anon.HASH.\1/g' "$1/tls-$n" >"$1/tls-$n.norm"
done
cmp "$1/tls-a.norm" "$1/tls-b.norm"
cat "$1/tls-a" "$1/tls-b"
