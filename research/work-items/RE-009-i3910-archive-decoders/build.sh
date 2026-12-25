#!/bin/bash
set -euo pipefail
A=research/work-items/RE-008-alt-state-type-decoders
B=research/work-items/RE-009-i3910-archive-bin
mkdir -p "$1"
out=$(realpath "$1")
rustc +1.95.0 -Vv
cargo +1.95.0 -V
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true"
RUSTFLAGS+=" --remap-path-prefix=$PWD=."
for vendor in rmp-serde-1.3.0 serde-1.0.229 serde_core-1.0.229 serde_json-1.0.154; do
    RUSTFLAGS+=" --remap-path-prefix=$PWD/src/node-runtime/vendor/$vendor=/home/ubuntu/hl/code_Mainnet/z_vendor/${vendor%-*}"
done
for variant in evm misc; do
    args=()
    if [[ "$variant" == misc ]];then args=(--features snapshot);fi
    (cd "$A/harness/$variant"; CARGO_TARGET_DIR="$out/$variant" cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu -j1 "${args[@]}")
done
# Keep archive-bin's own dirname available to item.rs with a one-job build.
sed -e 's/-j4 /-j1 /g;s/threads=4/threads=1/g' "$B/build.sh" > "$out/build.sh"
cp "$B/item.rs" "$out/"
bash "$out/build.sh" "$out/bin"
