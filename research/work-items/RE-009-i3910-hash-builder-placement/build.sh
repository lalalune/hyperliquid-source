#!/usr/bin/env bash
# From the repository root. Only build the Rust probes.
set -euo pipefail
d=$(dirname "$0")
p=research/work-items/RE-009-i3910-storage-exchange-abci-hash-wave3
manifest=research/work-items/RE-009-i3910-a-root-release/Cargo.toml
rustc +1.95.0 --version
flags=(-C opt-level=3 -C overflow-checks=yes -C codegen-units=256 --edition=2021)
for tree in a b; do
    out=work/hash-builder-$tree
    source_dir=work/hash-builder-input
    mkdir -p "$out" "$source_dir"
    cargo +1.95.0 build -j4 --offline --locked --release --manifest-path "$manifest" --target-dir "$out/deps"
    deps=$out/deps/release/deps
    alloc=("$deps"/libtikv_jemallocator-*.rlib)
    test "${#alloc[@]}" = 1
    cp "$p"/{app,base_crate,exchange_abci_hash}.rs "$source_dir/"
    patch --batch -p1 -d "$source_dir" < "$d/probe.patch"
    rustc +1.95.0 "${flags[@]}" --crate-type=rlib --crate-name=base_crate \
        -o "$out/libbase_crate.rlib" "$source_dir/base_crate.rs"
    rustc +1.95.0 "${flags[@]}" --crate-type=rlib --crate-name=mid_crate \
        --extern "base_crate=$out/libbase_crate.rlib" \
        -o "$out/libmid_crate.rlib" "$source_dir/exchange_abci_hash.rs"
    rustc +1.95.0 "${flags[@]}" --crate-type=bin --crate-name=app -C lto=thin \
        -C link-arg=-Wl,--emit-relocs,--threads=1 -L "dependency=$deps" -L "dependency=$out" \
        --extern "tikv_jemallocator=${alloc[0]}" --extern "mid_crate=$out/libmid_crate.rlib" \
        -o "$out/app" "$source_dir/app.rs"
done
