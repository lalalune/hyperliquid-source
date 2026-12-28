#!/bin/bash
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
node=$(realpath "${1:-$p/../../../artifacts/node/115/hl-node}")
export CARGO_BUILD_JOBS=1
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $node" | sha256sum -c
rustc -V
nice -n 15 rustc --edition=2021 --test "$p/../../../src/info-api/src/daily_volume.rs" -o unit
nice -n 15 ./unit --test-threads=1
nice -n 15 rustc --edition=2021 --crate-type bin --emit=obj -Csave-temps -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=2 "$p/daily.rs"
obj=$(nm -AS daily.daily*.o | awk -F: '/ [tT] .*6gather17h/{print $1}')
sym=$(nm "$obj" | awk '/ [tT] .*6gather17h/{print $3}')
objcopy -O binary --only-section=".text.$sym" "$obj" body
objdump -r -j ".text.$sym" "$obj" > relocs
cat relocs
readelf -wf "$node" | grep 'pc=000000000237c590..000000000237c6e4'
dd if="$node" of=target bs=1 skip=$((0x237c590-0x1000)) count=340 status=none
sha256sum body target
nice -n 15 rustc --edition=2021 --test "$p/compare.rs" -o compare
nice -n 15 ./compare --nocapture
