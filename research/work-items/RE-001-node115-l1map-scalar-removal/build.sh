#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
out=${1:?supply a new directory below work}
test ! -e "$out"
export CARGO_TARGET_DIR="$out/deps"
CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --locked --offline --release -j2 \
    --manifest-path src/node115-base/Cargo.toml
cargo +1.95.0 build --locked --offline --release -j2 \
    --manifest-path "$p/../RE-001-node115-foundation-l1map-exchange/Cargo.toml"
d="$CARGO_TARGET_DIR/release/deps"
base=("$d"/libnode115_base-*.rlib)
alloc=("$d"/libtikv_jemallocator-*.rlib)
test "${#base[@]}" = 1 && test "${#alloc[@]}" = 1 || exit 1
args=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie -Clto=thin
      -L "dependency=$d" --extern "node115_base=${base[0]}" --extern "tikv_jemallocator=${alloc[0]}")
rustc +1.95.0 -Vv
for layout in scalar peer; do
    for n in 4 8 16; do
        mkdir -p "$out/$layout/$n"
        rustc +1.95.0 --crate-name rmprobe "${args[@]}" -Ccodegen-units="$n" -Csave-temps \
            --cfg "$layout" --out-dir "$out/$layout/$n" "$p/probe.rs"
    done
done
rustc +1.95.0 --test "${args[@]}" -Ccodegen-units=8 -o "$out/check" "$p/cases.rs"
"$out/check" --test-threads=1
