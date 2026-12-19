#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
alloc=research/work-items/RE-008-node115-consensus-identity-batch-23/source/node.rs
CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --offline --locked --release -j3 \
    --features tokio-supervision --manifest-path src/node115-base/Cargo.toml --target-dir "$1/deps"
for kind in probe control; do
    d=$1/$kind
    mkdir -p "$d"
    cp "$p/base.rs" "$d"
    sed -n '/^use std::alloc/,/^static ALLOC/p' "$alloc" >"$d/node.rs"
    cat "$p/create.rs" >>"$d/node.rs"
    (
        cd "$d"
        deps=../deps/release/deps
        lib=("$deps"/libnode115_base-*.rlib)
        test "${#lib[@]}" = 1
        args=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin
              -Ldependency="$deps" --extern=node115_base="${lib[0]}" -Aunused-imports
              -Cllvm-args=-inline-threshold=75)
        weight=4000
        if [[ $kind = control ]]; then weight=2000; fi
        "${args[@]}" --crate-type=rlib -Ccodegen-units=1 -Clink-dead-code=yes \
            -Cllvm-args=-inline-cold-callsite-threshold=-1000 -Cllvm-args=-likely-branch-weight=$weight base.rs
        "${args[@]}" -Csave-temps -Cllvm-args=-threads=2 -Ccodegen-units=16 --extern=base=libbase.rlib \
            -Clink-arg=-Wl,--unresolved-symbols=ignore-all node.rs
    )
done
