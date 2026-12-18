#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$root"
p=research/work-items/RE-001-i3906-foundation-rebuild-peer-collect
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/work/peer-collect-replay-deps}"
export CARGO_BUILD_JOBS=2
export RUSTFLAGS='-C save-temps'
CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --manifest-path src/node115-base/Cargo.toml \
  --target x86_64-unknown-linux-gnu --offline --locked --release -j2
cargo +1.95.0 build --manifest-path research/work-items/RE-002-node115-collections-monomorph-census/harness/Cargo.toml \
  --package tikv-jemallocator --target x86_64-unknown-linux-gnu --offline --locked --release -j2
d="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
base=("$d"/libnode115_base-*.rlib)
alloc=("$d"/libtikv_jemallocator-*.rlib)
test "${#base[@]}" = 1 && test "${#alloc[@]}" = 1
mkdir -p work
out=$(mktemp -d "$root/work/peer-collect.XXXXXX")
rustc +1.95.0 -Vv
for run in a b; do
  mkdir "$out/$run"
  rustc +1.95.0 --edition=2024 --crate-name rmprobe -Copt-level=3 -Coverflow-checks=yes \
    -Crelocation-model=pie -Clto=thin -Ccodegen-units=10 -Csave-temps \
    -L "dependency=$d" --extern "node115_base=${base[0]}" --extern "tikv_jemallocator=${alloc[0]}" \
    --out-dir "$out/$run" "$p/probe.rs"
  python3 "$p/check.py" "$out/$run"
done
