#!/bin/bash
set -eu
src=$(dirname "$0")
prev=research/work-items/RE-001-node115-connection-captures
mkdir -p "$1"
flags=(+1.95.0 --edition=2024 -O -Coverflow-checks=yes -Ccodegen-units=1)
rustc "${flags[@]}" --crate-type=rlib "$prev/shared.rs" --out-dir "$1"
cat "$prev/tasks.rs" "$src/outer.rs" > "$1/tasks.rs"
for mode in normal wide tokio_test; do
    extra=()
    if test "$mode" = tokio_test; then
        CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 cargo +1.95.0 build --locked --offline -j2 \
            --release --manifest-path research/work-items/RE-001-node115-foundation-blocking/Cargo.toml \
            --target-dir "$2"
        deps=$2/release/deps
        libs=("$deps"/libtokio-*.rlib)
        test "${#libs[@]}" = 1
        extra=(--extern "tokio=${libs[0]}" -L "dependency=$deps")
    fi
    rustc "${flags[@]}" --crate-type=staticlib --extern shared="$1/libshared.rlib" \
        "${extra[@]}" --cfg "$mode" --remap-path-prefix="$1=outer" --emit=obj "$1/tasks.rs" -o "$1/$mode.o"
done
