#!/usr/bin/env bash
set -eu
library="$(rustc +1.95.0 --print sysroot)/lib/rustlib/src/rust/library"
out=work/whole-dep-rust-core
mkdir -p "$out"
build_core() (
    local profile=$1 frame=$2 debug=$3
    mkdir -p "$out/$profile"
    cd "$out/$profile"
    RUSTC_BOOTSTRAP=1 rustc +1.95.0 -Zunstable-options --crate-name core \
        --crate-type rlib --edition 2024 --target x86_64-unknown-linux-gnu \
        -Ccodegen-units=1 -Copt-level="${profile:0:1}" -Cforce-frame-pointers="$frame" \
        -Cdebuginfo="$debug" -Coverflow-checks=no -Csymbol-mangling-version=v0 \
        --emit="obj=$profile.o,dep-info=$profile.d" "$library/core/src/lib.rs"
)
build_core 3yes yes 0 &
first=$!
build_core 3no no 0
wait "$first"
build_core 2yes yes 0 &
second=$!
build_core 3non-leaf non-leaf 0
wait "$second"
build_core 3debug non-leaf 2
