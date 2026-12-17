#!/usr/bin/env bash
# Compile the existing locked probes only. Never execute their binaries.
set -eu
export CARGO_BUILD_JOBS=4
rustc +1.95.0 --version
for suffix in a b; do
  cargo +1.95.0 rustc --offline --locked --release \
    --manifest-path research/work-items/RE-009-i3910-a-root-release/Cargo.toml \
    --target-dir "work/upper-$suffix" -- -C link-arg=-Wl,--emit-relocs
  cargo +1.95.0 rustc --offline --locked --release \
    --manifest-path research/work-items/RE-009-node115-abci-reduction-placement/probe/Cargo.toml \
    --target-dir "work/red-$suffix" -- -C link-arg=-Wl,--emit-relocs
  deps=work/upper-$suffix/release/deps
  blake=("$deps"/libnode115_abci_blake3-*.rlib)
  jem=("$deps"/libtikv_jemallocator-*.rlib)
  rustc +1.95.0 --edition=2021 research/work-items/RE-009-i3910-a-root-release/probe.rs \
    --crate-name snapshot_root -C opt-level=2 -C overflow-checks=yes -C codegen-units=16 \
    -C lto=thin -C link-arg=-Wl,--emit-relocs -L "dependency=$deps" \
    --extern "node115_abci_blake3=${blake[0]}" --extern "tikv_jemallocator=${jem[0]}" \
    -o "work/writer-$suffix"
  python3 -B "$(dirname "$0")/census.py" "$suffix"
done
