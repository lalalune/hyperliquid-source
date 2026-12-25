#!/usr/bin/env bash
set -euo pipefail
d=$(dirname "$0")
out=${1:?fresh work/ subdirectory}
[[ $out == work/* && ! -e $out ]]
mkdir -p "$out/src"
b=research/work-items/RE-007-i3920-tracker-bool-field
cp "$b/Cargo.lock" "$out/"
sed "s|@ROOT@|$PWD|g" "$b/Cargo.toml.in" >"$out/Cargo.toml"
cp -r src/node115-db/vendor/rmp-0.8.14 "$out/"
vendor=src/node-runtime/vendor/rmp-serde-1.3.0
cp "$vendor/LICENSE" "$out/"
{
    sed '/^type Encoder/,$d' research/work-items/RE-001-i3929-tif-option-field/probe.rs
    cat "$d/probe.rs"
    echo 'use std::io::Write;'
    sed -n '/^struct FallibleWriter/,$p' "$vendor/src/encode.rs" |
        sed 's/^struct FallibleWriter/pub struct FallibleWriter/;s/FallibleWriter/Buffer/g'
} >"$out/src/lib.rs"
cd "$out"
cargo +1.95.0 rustc --locked --offline --release --target x86_64-unknown-linux-gnu --target-dir target --lib -- --emit=obj -Csave-temps -Copt-level=3 -Cpasses=argpromotion -Ccodegen-units=2
