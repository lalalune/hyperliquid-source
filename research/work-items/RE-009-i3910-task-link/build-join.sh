#!/usr/bin/env bash
# Reproduce the 354-byte JoinHandle object on Linux. Run from the checkout root.
set -euo pipefail
export CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1 CARGO_NET_OFFLINE=true
d=$(cd "$(dirname "$0")" && pwd)
out=${1:?supply a fresh scratch directory}
mkdir -p "$out"
out=$(cd "$out" && pwd)
rustc +1.95.0 -Vv
cargo +1.95.0 build --offline --locked --release -j1 --target-dir "$out/target" \
  --manifest-path research/work-items/RE-002-node115-tokio-driver-link/probe/Cargo.toml
cp research/work-items/RE-009-i3912-block-read-join-poll/probe.rs "$out/"
(
  cd "$out"
  deps=$PWD/target/release/deps
  tokio=("$deps"/libtokio-*.rlib)
  jem=("$deps"/libtikv_jemallocator-*.rlib)
  [[ ${#tokio[@]} == 1 && ${#jem[@]} == 1 ]]
  rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Csymbol-mangling-version=v0 \
    -L "dependency=$deps" --extern "tokio=${tokio[0]}" --extern "tikv_jemallocator=${jem[0]}" \
    -Ccodegen-units=16 -Clto=thin -Csave-temps -Clinker=true probe.rs
)
python3 -B "$d/extract_join.py" "$out"
