#!/bin/bash
set -euo pipefail
d=$(dirname "$0")
child=src/node115-priority-three/insert-return
out=$(mktemp -d work/nested034.XXXXXX)
trap 'rm -rf "$out"' EXIT
python3 "$d/verify.py"
rustc +1.95.0 --version
sha256sum "$child"/{Cargo.toml,src/lib.rs}
rustc +1.95.0 --edition=2024 --crate-name node115_insert_return --crate-type rlib \
    "$child/src/lib.rs" -o "$out/libnode115_insert_return.rlib"
rustc +1.95.0 --edition=2024 --test "$d/growth.rs" \
    --extern node115_insert_return="$out/libnode115_insert_return.rlib" -o "$out/check"
"$out/check" --test-threads=1
