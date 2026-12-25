#!/bin/bash
# MIT. Run from checkout root. No final link or probe execution.
set -euo pipefail
p=research/work-items/RE-002-node115-i11387-pair-b
mkdir -p work/i11387-pair-b
w=$(mktemp -d "$PWD/work/i11387-pair-b/objects.XXXXXXXX")
export TMPDIR="$w" CARGO_HOME="$w/home" CARGO_TARGET_DIR="$w/build" CARGO_BUILD_JOBS=1
export CARGO_NET_OFFLINE=true RUSTFLAGS=-Csymbol-mangling-version=v0
export JEMALLOC_OVERRIDE="${JEMALLOC_OVERRIDE:-/usr/lib/libjemalloc.so}"
test -f "$JEMALLOC_OVERRIDE"
t=x86_64-unknown-linux-gnu
mkdir "$CARGO_HOME"
cargo build --manifest-path src/node115-risk-outcome-rmp/Cargo.toml --locked --offline \
    --release -j1 -p primitive-types -p rmp-serde -p tikv-jemallocator --target "$t" >&2
d="$CARGO_TARGET_DIR/$t/release/deps"
args=()
for crate in primitive_types serde rmp_serde tikv_jemallocator; do
    libs=("$d/lib$crate"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$crate=${libs[0]}")
done
rustc --target "$t" --edition=2021 --crate-type=cdylib -Clto=thin -Clinker=true \
    -Csave-temps -Copt-level=3 -Csymbol-mangling-version=v0 -Coverflow-checks=yes \
    -Ccodegen-units=16 -L dependency="$d" -L dependency="$CARGO_TARGET_DIR/release/deps" \
    "${args[@]}" "$p/probe.rs" --out-dir "$w"
printf '%s\n' "$w"
