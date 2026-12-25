#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-i3910-iter37
v=src/node-runtime/vendor
x=research/work-items/RE-008-alt-state-type-decoders/harness/evm/p/src/lib.rs
w=src/node115-db/archive-block/wire.rs
ad=research/work-items/RE-009-i3910-maps36/adapter.rs
a=src/node115-db/vendor/alloy-primitives-1.7.3/src/log/mod.rs
j=research/work-items/RE-009-i3910-decode-reference/probe.rs
out=$(realpath -m "$1")
mkdir -p "$out"
cp "$p/iter.rs" "$out/iter.rs"
sed -n '118,130p' "$x" > "$out/bytes.rs"
sed -n '9,$p' "$v/serde_core-1.0.229/src/private/content.rs" > "$out/content.rs"
sed -n '6,47p' "$v/rmp-0.8.15/src/marker.rs" > "$out/marker.rs"
sed -n '27,51p' "$v/rmp-serde-1.3.0/src/decode.rs" > "$out/error.rs"
sed -n '15,18p' src/node115-base/src/l1_map.rs > "$out/maps.rs"
sed -n '20,25p;119,124p' "$a" > "$out/wire.rs"
sed -n '62,68p;71,76p;79,82p;85,93p;99p' "$w" >> "$out/wire.rs"
sed -n '137,138p;147,155p' "$j" > "$out/item.rs"
rustc +1.95.0 -vV
sha256sum "$x" "$ad" "$w" "$a" "$j" src/node115-base/src/l1_map.rs "$v"/{serde_core-1.0.229/src/private/content.rs,rmp-0.8.15/src/marker.rs,rmp-serde-1.3.0/src/decode.rs}
flags=(--edition=2021 -C opt-level=3 -C codegen-units=16 -C overflow-checks=yes -C relocation-model=pie --remap-path-prefix="$PWD=/src" --remap-path-prefix="$out=/src/probe" --out-dir "$out")
rustc +1.95.0 --crate-name jem_abi --crate-type rlib -C embed-bitcode=yes "$ad" "${flags[@]}"
rustc +1.95.0 --crate-name iter --extern jem_abi="$out/libjem_abi.rlib" -C lto=thin -C linker=true -C save-temps -C symbol-mangling-version=v0 "$out/iter.rs" "${flags[@]}"
(cd "$out"; sha256sum *.rs iter.iter.*rcgu.o)
