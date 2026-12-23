#!/usr/bin/env bash
# From the repository root: link the probe once per codegen-unit count and inspect it statically. Nothing is executed.
set -euo pipefail
p=research/work-items/RE-012-i3911-b-forward/cgu-placement
mkdir -p work
out=$(mktemp -d "$PWD/work/forward-cgu.XXXXXX")
export CARGO_HOME="$out/home" CARGO_TARGET_DIR="$out/build"
export RUSTFLAGS="--remap-path-prefix=$PWD=."
for cgu in ${CGUS:-1 2 3 4 5 8 16}; do
    echo "== codegen-units=$cgu"
    cargo +1.95.0 rustc --offline --locked --release --manifest-path "$p/Cargo.toml" -- \
        -Ccodegen-units=$cgu -Clink-arg=-Wl,--emit-relocs 2>&1 | grep -E "^(error|warning: unused)" || true
    python3 -B "$p/inspect_probe.py" "$CARGO_TARGET_DIR/release/heap-poll"
done
rm -rf "$out"
