#!/usr/bin/env bash
set -eu
out=$1
mkdir -p "$out"
# Rebuild the licensed unit constructor and allocator driver without running either.
base=research/work-items/RE-001-node115-l1map
options=(+1.95.0 --edition=2024 --target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=on -Ccodegen-units=16 --out-dir "$out" -Csymbol-mangling-version=v0)
rustc "${options[@]}" --crate-type=lib -Clinker-plugin-lto "$base-unit-rows/rows.rs"
rustc "${options[@]}" --crate-type=cdylib -Clto=thin -Csave-temps --extern rows="$out/librows.rlib" "$base-composite-rows/driver.rs"
# Independently compile the row cleanup in a separate context.
export RUSTFLAGS="-Csymbol-mangling-version=v0"
cargo +1.95.0 rustc --manifest-path "$(dirname "$0")/Cargo.toml" --release \
    --offline --locked -j5 --target x86_64-unknown-linux-gnu --target-dir "$out" \
    -- -Csave-temps -Ccodegen-units=16 -Cllvm-args=-inline-threshold=300
