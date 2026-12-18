#!/bin/bash
# From repository root, use a new work directory for each build.
set -euo pipefail
p=research/work-items/RE-008-alt-state-type-decoders
out=$PWD/work/$1
mkdir "$out"
mkdir -p "$out/tree/harness"
cp -R "$p/harness/state" "$out/tree/harness/"
src=$out/tree/harness/state/l/src/lib.rs
sed -i 's/walk_set::<User>/walk_set::<CValidator>/' "$src"
if [[ ${2:-} != user ]]; then
    sed -i 's/L1Map<User, Proposal>/L1Map<Hash32, Proposal>/g' "$src"
fi
args=(-Cllvm-args=-import-instr-limit=45)
if [[ ${2:-} == default ]]; then args=(); fi
export CARGO_TARGET_DIR=$out/objects
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true"
cd "$out/tree/harness/state"
cargo +1.95.0 rustc -p alt_state_decode_bin --release --offline --locked -j4 \
    --target x86_64-unknown-linux-gnu --features full -- "${args[@]}"
