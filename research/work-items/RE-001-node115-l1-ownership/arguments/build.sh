#!/bin/bash
set -euo pipefail
p=research/work-items/RE-001-node115-l1-ownership/arguments
out=$(mktemp -d "$PWD/work/l1-args.XXXXXX")
echo "$out"
export CARGO_MANIFEST_DIR="$PWD"
export CARGO_PROFILE_RELEASE_LTO=thin
for build in first second; do
    dir="$out/$build"
    deps="$dir/release/deps"
    cargo +1.95.0 build --offline --locked --release -j3 --target-dir "$dir" -p chrono \
        --manifest-path research/work-items/RE-002-node115-iso-calendar-date/reference/Cargo.toml
    cargo +1.95.0 build --offline --locked --release -j3 --target-dir "$dir" -p primitive-types \
        --manifest-path research/work-items/RE-001-i3917-bridge-tag6-unlock-encoder/harness_min/Cargo.toml
    flags=(--edition=2021 -O -C overflow-checks=yes)
    rustc +1.95.0 "${flags[@]}" --crate-type=rlib -C embed-bitcode=yes "$p/inner.rs" -o "$dir/libinner.rlib"
    chrono=("$deps"/libchrono-*.rlib)
    prim=("$deps"/libprimitive_types-*.rlib)
    flags+=(-L "dependency=$deps" --extern "inner=$dir/libinner.rlib" --extern "chrono=$chrono" --extern "primitive_types=$prim")
    rustc +1.95.0 "${flags[@]}" --emit=obj "$p/probe.rs" -o "$dir/direct.o"
    rustc +1.95.0 "${flags[@]}" --crate-type=staticlib -C lto=thin -C codegen-units=1 "$p/probe.rs" -o "$dir/probe.a"
    obj=$(ar t "$dir/probe.a" | grep '^probe\.probe\..*\.rcgu.o$')
    ar p "$dir/probe.a" "$obj" >"$dir/thin.o"
done
python3 "$p/verify.py" "$out" "$@"
