#!/usr/bin/env bash
set -eu
out=$1
mkdir "$out"
cp -r research/work-items/RE-002-node115-utc-millis-seed/{Cargo.lock,Cargo.toml,src} "$out/"
sed -i "s|\.\./RE-002-|$PWD/research/work-items/RE-002-|" "$out/Cargo.toml"
cat "$(dirname "$0")/increment.rs" >>"$out/src/main.rs"
sed -i '/^fn main() {/a\    std::hint::black_box(increment as *const ());' "$out/src/main.rs"
RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 cargo +1.95.0 build --release --locked --offline -j4 --manifest-path "$out/Cargo.toml"
