#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
D=research/work-items/RE-010-node115-l1-shared-abi-decode
mkdir -p "$1"
cp -R "$D/harness" "$1/probe"
sed '/^pub fn cached_arguments/i#[inline(never)]' src/node115-base/src/build_mode.rs >"$1/probe/base/src/lib.rs"
sed -i 's/node_base::argument_summary()/node_base::cached_arguments()/' "$1/probe/src/core_writer.rs"
for side in a b; do
    RUSTFLAGS="-C save-temps -C link-arg=-Wl,--emit-relocs" \
        cargo +1.95.0 build --release --offline --locked -j5 --target-dir "$1/$side" \
        --manifest-path "$1/probe/Cargo.toml" >"$1/$side.log" 2>&1 ||
        { tail -20 "$1/$side.log"; exit 1; }
done
RUSTFLAGS="-C save-temps -C link-arg=-Wl,--emit-relocs" \
    cargo +1.95.0 build --release --offline --locked -j5 --target-dir "$1/control" \
    --manifest-path "$D/harness/Cargo.toml" >"$1/control.log" 2>&1 ||
    { tail -20 "$1/control.log"; exit 1; }
