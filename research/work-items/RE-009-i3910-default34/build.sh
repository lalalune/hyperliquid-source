#!/bin/bash
# From the repository root. One Linux offline build of the prior two-CGU case.
set -eu -o pipefail
probe=research/work-items/RE-002-node115-revm-bytecode-default
out=$(realpath -m "${1:?supply an empty build directory}")
mkdir -p "$out"
test ! -e "$out/release"
rustc +1.95.0 --version --verbose
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true CARGO_PROFILE_RELEASE_CODEGEN_UNITS=2
export RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=/src"
CARGO_TARGET_DIR="$out" cargo +1.95.0 build --jobs 1 --offline --release --locked --manifest-path "$probe/Cargo.toml"
sha256sum "$out/release/revm_bytecode_default_probe"
