#!/bin/bash
# Capture post-LTO relocatable objects only. No executable is run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
python3 -B "$here/stage.py" "$out"
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
target=x86_64-unknown-linux-gnu
compile() {
    local name=$1
    shift
    CARGO_TARGET_DIR="$out/$name/target" cargo +1.95.0 --offline --locked \
        --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-link-lib=["jemalloc"]' \
        --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' \
        rustc --manifest-path "$out/$name/Cargo.toml" --target "$target" --release --lib -- \
        -Csymbol-mangling-version=v0 \
        -Clinker="$here/../RE-011-i3917-bridge-plain-serde-json/link.sh" "$@"
}
compile cache
compile error
# Use the same enum for the action-wire Display comparison without link-time specialization.
mkdir "$out/display"
cp -P "$out/error"/{Cargo.toml,Cargo.lock,error.rs,nested.rs,date-time} "$out/display/"
sed -i 's/"cdylib"/"rlib"/;s/lto = "thin"/lto = false/;s/codegen-units = 16/codegen-units = 1/' "$out/display/Cargo.toml"
compile display --emit=obj -Clto=thin -Cembed-bitcode=yes
