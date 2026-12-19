#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
alloc=research/work-items/RE-008-node115-consensus-identity-batch-23/source/node.rs
CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --offline --locked --release -j3 \
    --features tokio-supervision --manifest-path src/node115-base/Cargo.toml --target-dir "$1/deps"
for kind in probe optional control; do
    d=$1/$kind
    mkdir -p "$d"
    sed -n '/^use std::alloc/,/^static ALLOC/p' "$alloc" >"$d/node.rs"
    sed "s|= \"src/|= \"$PWD/src/|" "$p/roots.rs" >>"$d/node.rs"
    if [[ $kind = optional ]]; then
        sed -i "s/::<record_writer::RecordWriter>/::<Option<record_writer::RecordWriter>>/" "$d/node.rs"
    fi
    (
        cd "$d"
        libs=../deps/release/deps
        args=()
        for crate in node115_base anyhow chrono; do
            lib=("$libs"/lib"$crate"-*.rlib)
            test "${#lib[@]}" = 1
            args+=(--extern "$crate=${lib[0]}")
        done
        threshold=255
        if [[ $kind = control ]]; then threshold=225; fi
        rustc +1.95.0 --edition=2021 -Aunused -Copt-level=3 -Coverflow-checks=yes \
            -Crelocation-model=pie -Ccodegen-units=16 -Clto=thin -Csave-temps \
            -Clink-arg=-Wl,--unresolved-symbols=ignore-all -Cllvm-args=-threads=2 \
            -Ldependency="$libs" "${args[@]}" -Cllvm-args=-inline-threshold=$threshold \
            -Cllvm-args=-import-instr-limit=8 node.rs
    )
done
