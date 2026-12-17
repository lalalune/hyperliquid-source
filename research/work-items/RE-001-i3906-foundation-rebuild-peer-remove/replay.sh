#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-001-i3906-foundation-rebuild-peer-remove
(cd "$p" && sha256sum -c MANIFEST.sha256)
out=$(mktemp -d "$PWD/work/peer-remove.XXXXXX")
export CARGO_TARGET_DIR="$out/deps"
CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --release --offline --locked -j2 --manifest-path src/node115-base/Cargo.toml
cargo +1.95.0 build --release --offline --locked -j2 --manifest-path research/work-items/RE-001-node115-foundation-l1map-exchange/Cargo.toml
d="$CARGO_TARGET_DIR/release/deps"
base=("$d"/libnode115_base-*.rlib)
alloc=("$d"/libtikv_jemallocator-*.rlib)
test "${#base[@]}" = 1 && test "${#alloc[@]}" = 1
args=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie -Clto=thin -Ccodegen-units=10 -L "dependency=$d" --extern "node115_base=${base[0]}" --extern "tikv_jemallocator=${alloc[0]}")
for run in a b; do
 mkdir "$out/$run"
 rustc +1.95.0 --crate-name rmprobe "${args[@]}" -Csave-temps --out-dir "$out/$run" "$p/probe.rs"
 python3 "$p/check.py" "$out/$run"
done
rustc +1.95.0 --test "${args[@]}" -o "$out/cases" research/work-items/RE-001-node115-l1map-scalar-removal/cases.rs
"$out/cases" --test-threads=1
