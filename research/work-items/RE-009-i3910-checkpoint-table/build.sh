#!/bin/bash
set -euo pipefail
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
p="$(cd "$(dirname "$0")" && pwd)"
python3 -B "$p/prepare.py" "$1"
d="$(cd "$1" && pwd)"
rustc -Vv
cargo -V
for rev in before after; do
    export CARGO_TARGET_DIR="$d/$rev-target"
    cd "$d/$rev-tree"
    cargo build --locked --offline --manifest-path src/node115-db/checkpoint-hash/Cargo.toml -j1
    deps=$CARGO_TARGET_DIR/debug/deps
    args=(--edition=2024 -Copt-level=1 -Coverflow-checks=yes -L "dependency=$deps")
    for crate in node115_checkpoint_hash node115_abci node115_db revm_bytecode; do
        libs=("$deps"/lib"$crate"-*.rlib)
        test "${#libs[@]}" -eq 1
        args+=(--extern "$crate=${libs[0]}")
    done
    rustc "${args[@]}" "$d/compare_table.rs" -o "$CARGO_TARGET_DIR/comparison"
    "$CARGO_TARGET_DIR/comparison" > "$d/$rev.tsv"
    cmp "$d/$rev.tsv" "$p/$rev.tsv"
    echo "$rev public table results reproduced"
done
cargo test --locked --offline --manifest-path src/node115-db/checkpoint-hash/Cargo.toml -j1 -- --test-threads=1
