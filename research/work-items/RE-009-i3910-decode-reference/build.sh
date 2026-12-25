#!/bin/bash
# Run from repository root. No captured executable or linked probe is run.
set -euo pipefail
p=$(dirname "$0")
out=$1
mkdir "$out"
out=$(realpath "$out")
export CARGO_TARGET_DIR="$out" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
export RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0 -Cllvm-args=-threads=1 -Clink-arg=-Wl,--emit-relocs"
for dir in src/node115-db/vendor/serde{,_core}-1.0.228 src/node-runtime/vendor/rmp-serde-1.3.0; do
    v=${dir##*/}
    RUSTFLAGS+=" --remap-path-prefix=$PWD/$dir=/home/ubuntu/hl/code_Mainnet/z_vendor/${v%-*}"
done
case ${2:-primary} in
    primary) manifest="$p/Cargo.toml"; checker="$p/check.py";;
    binary)
        python3 -B "$p/alternate.py" --stage "$out/control"
        manifest="$out/control/Cargo.toml"
        checker="$p/alternate.py";;
    *) echo "expected primary or binary" >&2; exit 1;;
esac
cargo +1.95.0 build --manifest-path "$manifest" --release --locked --offline -j1 --target x86_64-unknown-linux-gnu
python3 -B "$checker" --built "$out/x86_64-unknown-linux-gnu/release"
