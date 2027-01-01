#!/bin/bash
# Run from the repository root. The link only drives ThinLTO. Never load down.so.
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
p=$(dirname "$0")
mkdir -p work
for unit in wide revbool; do
  out=$1/$unit
  mkdir -p "$out"
  cp "$p/$unit.rs" "$out/test.rs"
  cp "$p/allocator.rs" "$out/"
  cat src/node115-base/src/l1_map.rs "$p/$unit-users.rs" > "$out/l1map.rs"
  (cd "$out"
   rustc +1.95.0 --edition=2024 --target=x86_64-unknown-linux-gnu -C opt-level=3      -C overflow-checks=yes --crate-type=cdylib -C lto=thin -C codegen-units=16      -C save-temps --crate-name=down test.rs -o down.so -C link-arg=-Wl,--unresolved-symbols=ignore-all)
done
