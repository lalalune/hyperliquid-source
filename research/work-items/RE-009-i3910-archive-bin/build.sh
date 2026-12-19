#!/bin/bash
set -euo pipefail
packet=$(dirname "$0")
src=research/work-items/RE-008-alt-state-type-decoders/harness/evm
mkdir "$1"
out=$(realpath "$1")
export CARGO_TARGET_DIR="$out"
map="--remap-path-prefix=$PWD/src/node-runtime/vendor/serde_core-1.0.229=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core"
export RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0 -Clinker=true $map"
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
cargo +1.95.0 build --manifest-path "$src/Cargo.toml" -j4 --target x86_64-unknown-linux-gnu --release --offline --locked
d="$out/x86_64-unknown-linux-gnu/release/deps"
mkdir "$out/model"
cp "$src/l/src/state.rs" "$out/model/"
sed 's/pub receipts: Vec<ReceiptWire>/pub receipts: Vec<Item<ReceiptWire>>/;
     s/pub tx: TransactionWire, pub receipt: Option<ReceiptWire>/pub tx: Item<TransactionWire>, pub receipt: Option<Item<ReceiptWire>>/'     "$src/l/src/node.rs" >"$out/model/node.rs"
cat "$packet/item.rs" >>"$out/model/node.rs"
cat "$src/l/src/lib.rs" >"$out/model/main.rs"
sed 's/alt_evm_decode::exercise_all/exercise_all/' "$src/b/src/main.rs" >>"$out/model/main.rs"
args=()
for x in serde rmp rmp_serde alt_evm_primitives alt_u256 once_cell; do
    lib=("$d"/lib"$x"-*.rlib)
    test "${#lib[@]}" = 1
    args+=(--extern "$x=${lib[0]}")
done
rustc +1.95.0 -Copt-level=3 -Cllvm-args=-threads=4 -Clto=thin -Csave-temps -Clinker=true \
    -Coverflow-checks=yes -Ccodegen-units=16 -Csymbol-mangling-version=v0 \
    --crate-name alt_evm_decode --edition 2021 -L dependency="$out/release/deps" \
    -L dependency="$d" "${args[@]}" "$map" --remap-path-prefix="$out/model=archive" \
    "$out/model/main.rs" -o "$out/model/test"
