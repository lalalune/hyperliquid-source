#!/bin/bash
set -euo pipefail
p=research/work-items/RE-009-i3910-a-root-release
rustc +1.95.0 --version
for suffix in a b; do
  out=work/upper-$suffix
  cargo +1.95.0 rustc -j 4 --offline --locked --release --manifest-path "$p/Cargo.toml" \
    --target-dir "$out" -- -C link-arg=-Wl,--emit-relocs
  deps=$out/release/deps
  blake=("$deps"/libnode115_abci_blake3-*.rlib)
  jem=("$deps"/libtikv_jemallocator-*.rlib)
  rustc +1.95.0 --edition=2021 "$p/probe.rs" --crate-name snapshot_root \
    -C overflow-checks=yes -C opt-level=3 -C codegen-units=16 -C lto=thin \
    -C llvm-args=-inline-threshold=300 -C link-arg=-Wl,--emit-relocs \
    -L "dependency=$deps" --extern "node115_abci_blake3=${blake[0]}" \
    --extern "tikv_jemallocator=${jem[0]}" -o "work/upper-writer-$suffix"
done
