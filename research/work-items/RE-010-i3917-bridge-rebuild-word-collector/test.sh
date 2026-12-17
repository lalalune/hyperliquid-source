#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-010-i3917-bridge-rebuild-word-collector
build=work/worker32/semantics
mkdir -p "$build"
rustc +1.95.0 --edition=2021 --crate-type rlib --crate-name node115_bridge_word_flatten src/node115-bridge-word-flatten/src/lib.rs -o "$build/libnode115_bridge_word_flatten.rlib"
rustc +1.95.0 --edition=2021 --test "$p/semantics.rs" --extern "node115_bridge_word_flatten=$build/libnode115_bridge_word_flatten.rlib" -o "$build/test"
"$build/test" --test-threads=2
CARGO_TARGET_DIR="$PWD/work/worker32/semantics/cargo" CARGO_BUILD_JOBS=2 cargo +1.95.0 test --offline --locked --manifest-path src/node115-bridge-word-flatten/Cargo.toml -- --test-threads=2
