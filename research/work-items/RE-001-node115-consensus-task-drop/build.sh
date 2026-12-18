#!/bin/bash
set -eu
p=$(dirname "$0")
out=$1
deps=$2
lib=research/work-items/RE-001-node115-foundation-blocking
shared=research/work-items/RE-001-node115-connection-captures/shared.rs
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 cargo +1.95.0 build --locked --offline --release -j2 \
    --manifest-path "$lib/Cargo.toml" --target-dir "$deps/tokio"
t=$deps/tokio/release/deps
tokio=("$t"/libtokio-*.rlib)
test "${#tokio[@]}" = 1
mkdir -p "$out"
flags=(+1.95.0 --edition=2024 -O -Coverflow-checks=yes -Ccodegen-units=1)
rustc "${flags[@]}" --crate-type=rlib "$shared" --out-dir "$out"
for mode in normal hidden short reverse; do
    rustc "${flags[@]}" --crate-type=staticlib "$p/server.rs" --extern shared="$out/libshared.rlib" \
        -L "dependency=$t" --extern "tokio=${tokio[0]}" --cfg "$mode" --emit=obj -o "$out/$mode.o"
done
