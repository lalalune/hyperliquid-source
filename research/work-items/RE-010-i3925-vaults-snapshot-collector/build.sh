#!/bin/bash
set -euo pipefail
here=$(dirname "$0")
prior=research/work-items/RE-010-i3925-vaults-deposit-snapshot
manifest=research/work-items/RE-001-i3925-vaults-deposit-shares-narrow/harness/Cargo.toml
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes)
for out in "$@"; do
    cargo +1.95.0 build -p tikv-jemallocator --manifest-path "$manifest" --target-dir "$out" \
        --locked --offline --release -j4
    deps="$out/release/deps"
    rustc +1.95.0 "${flags[@]}" -Cembed-bitcode=yes --crate-name=base --crate-type=rlib \
        "$prior/base.rs" -o "$out/libbase.rlib"
    libs=(--extern base="$out/libbase.rlib" -L dependency="$deps"
          --extern tikv_jemallocator="$(echo "$deps"/libtikv_jemallocator-*.rlib)")
    for name in snapshot control; do
        opts=()
        if [[ $name == control ]]; then opts=(--cfg control); fi
        rustc +1.95.0 "${flags[@]}" "${opts[@]}" --crate-name=snapshot -Clto=thin \
            -Ccodegen-units=1 -Clink-arg=-Wl,--emit-relocs "$here/snapshot.rs" "${libs[@]}" -o "$out/$name"
        rustc +1.95.0 "${flags[@]}" "${opts[@]}" --test "$here/snapshot.rs" "${libs[@]}" -o "$out/$name-tests"
        "$out/$name-tests" --test-threads=1
    done
done
