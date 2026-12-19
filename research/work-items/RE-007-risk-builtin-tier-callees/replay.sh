#!/usr/bin/env bash
# Repeat the initializer experiment with the shrink_to specialization shared.
set -euo pipefail
here=$(dirname "$0")
out=${1:-$(mktemp -d work/joint-tiers.XXXXXXXX)}
echo "$out"
base=research/work-items/RE-007-risk-builtin-tier-init
mkdir -p "$out"
export CFLAGS=-g0
cargo +1.95.0 rustc --locked --offline --release -j 3 \
  --manifest-path src/node115-risk-spot-keyed-refresh/Cargo.toml \
  --target-dir "$out" -p tikv-jemallocator --lib -- -Cembed-bitcode=yes
deps=$out/release/deps
libs=("$deps"/libtikv_jemallocator-*.rlib)
test "${#libs[@]}" = 1
flags=(+1.95.0 --edition=2021 -O -Coverflow-checks=yes)
rustc "${flags[@]}" --crate-type=rlib -Cembed-bitcode=yes \
  research/work-items/RE-001-node115-l1-margin-closure/tiers.rs -o "$out/libtiers.rlib"
for mode in trim reuse; do
  mkdir "$out/$mode"
  sed '/^fn main() {/,$d' "$base/margin.rs" > "$out/$mode/margin.rs"
  cat "$here/$mode.rs" >> "$out/$mode/margin.rs"
  for build in a b; do
    mkdir "$out/$mode/$build"
    rustc "${flags[@]}" -Clto=thin -Csave-temps -Cllvm-args=-import-instr-limit=150 \
      -L dependency="$deps" --extern tikv_jemallocator="${libs[0]}" "$out/$mode/margin.rs" \
      -Clinker=true -o "$out/$mode/$build/init" --extern tiers="$out/libtiers.rlib" -Ccodegen-units=4
  done
done
