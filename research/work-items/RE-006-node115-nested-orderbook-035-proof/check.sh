#!/bin/bash
set -euo pipefail
p=research/work-items/RE-006-node115-nested-orderbook-035-proof
child=src/node115-priority-three/sorted-set-read/src/lib.rs
mkdir -p work
tmp=$(mktemp -d work/035.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" > "$tmp/offline.log"
diff -u "$p/offline.log" "$tmp/offline.log"
echo "0fc460402421e0ec74faaded6ff1df21cae9fbafdb8916c26ff10d962944a8be  $child" | sha256sum -c -
rustc +1.95.0 --edition=2024 --crate-type=rlib --crate-name node115_sorted_set_read "$child" -o "$tmp/libchild.rlib"
rustc +1.95.0 --edition=2024 --test "$p/leaf.rs" --extern node115_sorted_set_read="$tmp/libchild.rlib" -o "$tmp/leaf"
"$tmp/leaf" --test-threads=1
