#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
h=research/work-items/RE-006-node115-orderbook-twap-writers/harness
cargo +1.95.0 build --manifest-path "$h/Cargo.toml" --target-dir "$1" --release --locked --offline -j3
d=$1/release/deps
args=()
for lib in node115_alt_trading_action_serialize serde rmp rmp_serde tikv_jemallocator; do
    files=("$d"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
# Move the key wrapper to the voter entry, retaining both signatures.
sed -e 's/Proposal/Voter/g' -e 's/vks: L1Map<Hash/vks: L1Map<Voter/' \
    -e 's/Q(Voter)/Q(Hash)/' -e 's/vts: L1Map<Voter/vts: L1Map<Hash/' \
    -e 's/type Pair = (Voter/type Pair = (Hash/' \
    -e 's/<L1Map<H160, ValueState>>/<(\&Hash, \&ValueState)>/' "$p/pair.rs" >"$1/control.rs"
for name in first second control; do
    src="$p/pair.rs"
    if [[ $name == control ]]; then src="$1/control.rs"; fi
    out="$1/$name.objects"
    mkdir "$out"
    rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=16 \
      -Cllvm-args=-import-instr-limit=100 -Cllvm-args=-threads=2 -Cllvm-args=-inline-threshold=500 \
      --emit=obj -Clto=thin -Clinker=true --out-dir "$out" -L "dependency=$d" \
      "${args[@]}" --crate-name pair "$src"
done
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -L "dependency=$d" \
  "${args[@]}" -o "$1/data" "$p/data.rs"
"$1/data" >"$1/encoded.txt"
