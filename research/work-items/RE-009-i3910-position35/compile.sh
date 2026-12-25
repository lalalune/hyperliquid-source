#!/bin/bash
set -euo pipefail
out=$(cd "${1:?scratch}" && pwd)
mode=${2:?label}
p=research/work-items/RE-009-i3910-marker-reference
export CARGO_HOME="$out/home" CARGO_TARGET_DIR="$out/target" CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0 CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
export PYTHONDONTWRITEBYTECODE=1 OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS JEMALLOC_OVERRIDE
export ROCKSDB_LIB_DIR="$(cat "$out/native-dir")" SNAPPY_LIB_DIR="$(cat "$out/native-dir")"
export ROCKSDB_STATIC=1 SNAPPY_STATIC=1 RUSTFLAGS="-C save-temps"
cd "$out/graph"
cargo +1.95.0 build --release --locked --offline --manifest-path "$p/Cargo.toml" > "$out/$mode.cargo.log" 2>&1 || {
    tail -60 "$out/$mode.cargo.log"; exit 1;
}
grep -E 'Compiling (base |marker-reference )|Finished ' "$out/$mode.cargo.log"
cp "$out/target/release/marker-reference" "$out/$mode.elf"
(cd "$out" && sha256sum "$mode.elf")
