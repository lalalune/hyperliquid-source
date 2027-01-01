#!/usr/bin/env bash
# Build the shared tracker and parking_lot from existing locked graphs.
set -euo pipefail
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
out=${1:?supply a new build directory in work}
mkdir -p "$(dirname "$out")"
mkdir "$out"
out=$(cd "$out" && pwd)
[[ $(uname -sm) = "Linux x86_64" ]]
export CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0
bash "$here/../RE-001-foundation-tracker-bindings/build.sh" "$out/tracker"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 CARGO_PROFILE_RELEASE_PANIC=unwind \
CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_LTO=thin \
CARGO_TARGET_DIR="$out/park" RUSTFLAGS="-C llvm-args=-threads=2" \
cargo +1.95.0 build --release --offline --locked --lib --features async-tcp \
    --manifest-path "$root/src/net-utils/Cargo.toml"
bash "$here/compile.sh" "$out"
