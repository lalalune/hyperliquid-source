#!/usr/bin/env bash
# Compile the existing hinted-capacity map with two additional value types.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
packet=$(realpath "$(dirname "$0")")
src="$packet/../RE-001-node115-foundation-rows-hinted-second-copy/harness"
mkdir -p work
out=$(mktemp -d "$PWD/work/rmp-keys.XXXXXXXX")
echo "$out"
export CARGO_HOME="$out/cargo" CARGO_TARGET_DIR="$out/target" CARGO_INCREMENTAL=0
RUSTFLAGS="-C symbol-mangling-version=v0 -Cllvm-args=-import-instr-limit=60" \
    cargo +1.95.0 build --manifest-path "$src/Cargo.toml" -j 3 --offline --locked --release --workspace
dep="$out/target/release/deps"
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=y -Csymbol-mangling-version=v0 -Ldependency="$dep")
for lib in serde tikv_jemallocator alt_state_decode rmp_serde; do
    libs=("$dep"/lib"$lib"-*.rlib)
    [[ ${#libs[@]} = 1 && -f "${libs[0]}" ]]
    flags+=(--extern "$lib=${libs[0]}")
done
rustc +1.95.0 "${flags[@]}" --crate-type=rlib --out-dir "$out" "$packet/rowlib.rs"
rustc +1.95.0 "${flags[@]}" --extern "rowlib=$out/librowlib.rlib" -Clto=thin \
    -Ccodegen-units=16 -Cllvm-args=-threads=2 --emit=obj --out-dir "$out" "$packet/read.rs"
python3 -B "$packet/replay.py" "$out"
