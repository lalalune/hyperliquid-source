#!/usr/bin/env bash
# From the repository root on Linux x86-64. Never execute the node or either linked probe.
set -euo pipefail
p=$(dirname "$0")
wi=research/work-items
t=x86_64-unknown-linux-gnu
mkdir "${1:?provide a fresh scratch directory}"
work=$(realpath "$1")
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0
export RAYON_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 PYTHONDONTWRITEBYTECODE=1
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0
unset CARGO_ENCODED_RUSTFLAGS
rustc +1.95.0 -vV
cargo +1.95.0 -V
sha256sum -c --quiet "$p/PINNED.sha256"
export RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0 -Cllvm-args=-threads=1 -Clink-arg=-Wl,--emit-relocs"
cm=(--release --locked --offline --target "$t" --lib -j1)
export CARGO_TARGET_DIR="$work/alloy"
cargo +1.95.0 build --manifest-path "$p/Cargo.toml" "${cm[@]}"
a="$wi/RE-008-alt-state-type-decoders/harness/evm"
map="--remap-path-prefix=$PWD/src/node-runtime/vendor/serde_core-1.0.229=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core"
export CARGO_TARGET_DIR="$work/archive"
RUSTFLAGS="$RUSTFLAGS $map" cargo +1.95.0 build --manifest-path "$a/Cargo.toml" "${cm[@]}" -p alt_evm_decode
unset RUSTFLAGS
bash "$p/link.sh" "$work" "$map"
python3 -B "$p/check.py" --built "$work" --self-test
