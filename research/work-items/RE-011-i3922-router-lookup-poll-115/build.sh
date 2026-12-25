#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir "${1:?supply a new output directory}"
out=$(cd "$1" && pwd)
cp -R "$here/harness" "$out/input"
cd "$out/input"
case "${2:-regular}" in
    regular) ;;
    half-limit) sed -i 's/const LIMIT: usize = 1 << 20;/const LIMIT: usize = 1 << 19;/' src/main.rs ;;
    *) echo "unknown variant" >&2; exit 2 ;;
esac
export CARGO_TARGET_DIR="$out/target" CARGO_INCREMENTAL=0
export RUSTFLAGS="-Csymbol-mangling-version=v0"
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-1} RAYON_NUM_THREADS=${RAYON_NUM_THREADS:-1}
rustc +1.95.0 -vV
cargo +1.95.0 --version
cargo +1.95.0 rustc --offline --locked --release --bin method_router -- \
  -Csave-temps -Ccodegen-units=16 -Cllvm-args=-inline-cold-callsite-threshold=55 \
  -Clink-arg=-Wl,--emit-relocs
