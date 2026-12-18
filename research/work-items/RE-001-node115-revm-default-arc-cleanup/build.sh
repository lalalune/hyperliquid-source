#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
out=$1
w2=research/work-items/RE-002-node115-thinlto-wave2-census/w2b
w6=research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_alloy_revm_deep
cargo +1.95.0 build --manifest-path "$w2/Cargo.toml" --release --locked --offline -j 5 \
    --target-dir "$out" -p serde -p once_cell -p alloy-primitives -p tikv-jemallocator -p bitvec
d="$out/release/deps"
r="$out/obj"
mkdir -p "$r"
python3 - "$w6/Cargo.lock" "$r" "${CARGO_HOME:-$HOME/.cargo}" <<'PY'
import hashlib, sys, tarfile, tomllib
from pathlib import Path
lock, dest, home = map(Path, sys.argv[1:])
for name in ["revm-primitives", "revm-bytecode"]:
    pkg, = [p for p in tomllib.loads(lock.read_text())["package"]
            if p["name"] == name and p["version"] == "41.0.0"]
    archive, = home.glob("registry/cache/index.crates.io-*/"+name+"-41.0.0.crate")
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == pkg["checksum"]
    with tarfile.open(archive) as source:
        source.extractall(dest, filter="data")
PY
flags=(-O -Coverflow-checks=yes --edition=2021 -L "dependency=$d" -L "dependency=$r" --out-dir "$r")
lib=(-Clinker-plugin-lto --cfg 'feature="std"' --cfg 'feature="serde"' --crate-type lib)
rustc +1.95.0 "${flags[@]}" "${lib[@]}" --crate-name revm_primitives \
    --extern "serde=$(echo "$d"/libserde-*.rlib)" --extern "once_cell=$(echo "$d"/libonce_cell-*.rlib)" \
    --extern "alloy_primitives=$(echo "$d"/liballoy_primitives-*.rlib)" "$r/revm-primitives-41.0.0/src/lib.rs"
rustc +1.95.0 "${flags[@]}" "${lib[@]}" -Ccodegen-units=2 --crate-name revm_bytecode \
    --extern "serde=$(echo "$d"/libserde-*.rlib)" --extern "bitvec=$(echo "$d"/libbitvec-*.rlib)" \
    --extern "primitives=$r/librevm_primitives.rlib" "$r/revm-bytecode-41.0.0/src/lib.rs"
rustc +1.95.0 "${flags[@]}" -Copt-level="${LEVEL:-2}" -Ccodegen-units=2 -Clto=thin -Csave-temps \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" \
    --extern "revm_bytecode=$r/librevm_bytecode.rlib" "$p/default_arc.rs"
