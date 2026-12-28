#!/usr/bin/env bash
# RE-001 #3906. Only the independent decision probe runs.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../../.."
mkdir "$1"
out=$(realpath "$1")
export CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true RUSTFLAGS=-Cembed-bitcode=yes
rustc +1.95.0 -Vv
cargo +1.95.0 build --release --locked --offline -j4 --manifest-path src/node115-base/Cargo.toml \
    --target-dir "$out/base" --lib
cargo +1.95.0 build --release --locked --offline -p rustc-hash --target-dir "$out/fx" \
    --manifest-path "$here/../RE-002-node115-fx-entry-pair/Cargo.toml"
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=on -L "dependency=$out/base/release/deps"
       --extern "node115_base=$out/base/release/libnode115_base.rlib" --out-dir "$out")
rustc +1.95.0 "${flags[@]}" -Ccodegen-units=16 -Csave-temps --crate-name=decision "$here/driver.rs"
"$out/decision" > "$out/trace.txt"

# Retain the three HashMap::entry instantiations in a library codegen unit.
flags+=(-Ccodegen-units=12 -L "dependency=$out/fx/release/deps"
        --extern "rustc_hash=$(echo "$out/fx/release/deps"/librustc_hash-*.rlib)")
rustc +1.95.0 "${flags[@]}" --crate-type=rlib -Cembed-bitcode=yes "$here/typed.rs"
echo 'fn main() { typed::retain(); }' > "$out/client.rs"
rustc +1.95.0 "${flags[@]}" --extern "typed=$out/libtyped.rlib" -Clto=thin -Csave-temps \
    -Clinker=true "$out/client.rs"
