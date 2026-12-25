#!/usr/bin/env bash
# From the checkout root, run in a fresh scratch directory.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1 RUSTUP_TOOLCHAIN=1.95.0
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
d=$1
python3 -B "$p/project.py" "$d"
export CARGO_TARGET_DIR="$(cd "$d" && pwd)/target"
rustc -Vv
cargo build --release --manifest-path src/node115-db/checkpoint-hash/Cargo.toml \
    --offline --locked -j1 -p alloy-primitives -p rmp-serde -p serde -p revm-bytecode
deps="$CARGO_TARGET_DIR/release/deps"
args=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -L "dependency=$deps")
for pkg in alloy_primitives revm_bytecode serde rmp_serde; do
    libs=("$deps"/lib"$pkg"-*.rlib)
    test "${#libs[@]}" -eq 1
    args+=(--extern "$pkg=${libs[0]}")
done
rustc "${args[@]}" "$d/compare.rs" -o "$d/comparison"
"$d/comparison" > "$d/result.tsv"
cmp "$d/result.tsv" "$p/result.tsv"
