#!/usr/bin/env bash
# Run at repository root. Both builds use separate target directories.
set -euo pipefail
packet=research/work-items/RE-010-node115-i3917-pair-b
probe=research/work-items/RE-011-node115-bridge-identity-batch-1/probe.rs
work=work/i3917-pair-b
mkdir -p "$work"
export TMPDIR="$PWD/$work" CARGO_HOME="$PWD/$work/cargo" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
for build in first second; do
    dir="$work/$build"
    cargo +1.95.0 build --offline --locked --release -j1 --quiet \
        --manifest-path src/bridge/Cargo.toml --target-dir "$dir"
    for source in "$probe" "$packet/with_caller.rs"; do
        name=$(basename "$source" .rs)
        rustc +1.95.0 --edition=2021 --crate-type=rlib -C relocation-model=pie \
            -C opt-level=3 -C overflow-checks=yes -C codegen-units=1 --emit=obj \
            --extern "bridge=$dir/release/libbridge.rlib" -L "dependency=$dir/release/deps" \
            "$source" -o "$dir/$name.o"
    done
    sha256sum "$dir/probe.o" "$dir/with_caller.o"
done
