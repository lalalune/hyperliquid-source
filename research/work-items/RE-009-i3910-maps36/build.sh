#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-i3910-maps36
out=$(realpath -m "$1")
mkdir -p "$out"
jem="$p/adapter.rs"
if [[ "$#" = 2 ]];then
    [[ "$2" = local ]] || exit 2
    jem=research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs
fi
column=src/node115-db/vendor/rocksdb-0.21.0/src/column_family.rs
export ROCKS_COLUMN="$out/column.rs"
sed -n '53,55p;83,95p' "$column" > "$ROCKS_COLUMN"
db=src/node115-db/vendor/rocksdb-0.21.0/src/db.rs
sed -n '55,62p;70,72p;83,99p' "$db" >> "$ROCKS_COLUMN"
rustc +1.95.0 -vV
lib=$(rustc +1.95.0 --print target-libdir)
sha256sum "$p/maps.rs" "$jem" "$column" "$db" "$ROCKS_COLUMN" src/node115-db/src/snapshot.rs "$lib"/lib{core,alloc,std}-*.rlib
flags=(--remap-path-prefix="$PWD=/src" --remap-path-prefix="$out=/tmp/maps" --out-dir "$out" -C opt-level=3 -C codegen-units=16 -C overflow-checks=yes -C relocation-model=pie)
rustc +1.95.0 --edition=2021 --crate-name jem_abi --crate-type rlib -C embed-bitcode=yes "$jem" "${flags[@]}"
rustc +1.95.0 --edition=2021 --crate-name maps --extern jem_abi="$out/libjem_abi.rlib" -C lto=thin -C save-temps -C linker=true -C symbol-mangling-version=v0 "$p/maps.rs" "${flags[@]}"
if [[ "$#" = 1 ]]; then
    src=research/work-items/RE-009-i3910-selector-pair/probe.rs
    sha256sum "$src" src/node115-db/src/snapshot.rs
    rustc +1.95.0 --edition=2021 --remap-path-prefix="$PWD=/src" --remap-path-prefix="$out=/tmp/maps" --out-dir "$out" --crate-name selector_pair --extern tikv_jemallocator="$out/libjem_abi.rlib" -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie -C lto=thin -C codegen-units=16 -C save-temps -C linker=true -C symbol-mangling-version=v0 "$src"
    (cd "$out"; sha256sum selector_pair.selector_pair.*.rcgu.o)
fi
cd "$out"
sha256sum maps.maps.*.rcgu.o maps.core-*.rcgu.o
