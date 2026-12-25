#!/usr/bin/env bash
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
d=$1
mkdir "$d"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 RAYON_NUM_THREADS=1
rustc +1.95.0 -vV
for i in a b; do
    python3 -B "$p/build.py" "$d/$i"
done
cmp "$d/a/order.json" "$d/b/order.json"
if test -f "$p/order.json"; then cmp "$d/a/order.json" "$p/order.json"; fi
(cd "$d"; sha256sum a/order.json b/order.json)
