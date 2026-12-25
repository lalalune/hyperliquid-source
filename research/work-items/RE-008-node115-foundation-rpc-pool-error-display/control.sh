#!/usr/bin/env bash
# Negative control, from the repository root. Copies the packet to a scratch directory, makes inner
# variant V1 fieldless (inner error 16 bytes, so the outer enum gets its own tag instead of the niche
# in the inner tag) and prints the size of the rebuilt Display. Never runs binaries.
set -eu
p=research/work-items/RE-008-node115-foundation-rpc-pool-error-display
root=$PWD
tmp=$(mktemp -d "${TMPDIR:-/tmp}/rpe-control.XXXXXX")
trap "rm -rf $tmp" EXIT
cp -r "$p"/. "$tmp"/
sed -i "s/V1(u128, u128),/V1,/; s/inner variant 1: {0} {1}/inner variant 1/" "$tmp/inner/src/lib.rs"
sed -i "s#../../../src/#$root/src/#" "$tmp/Cargo.toml"
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$tmp/target" cargo +1.95.0 rustc --bin rpc-pool-error-display \
    --release --offline --locked --manifest-path "$tmp/Cargo.toml" -- -C link-arg=-Wl,--emit-relocs >/dev/null 2>&1
nm -S "$tmp/target/release/rpc-pool-error-display" | grep "probe..RpcPoolError.*Display" | awk "{print \"control size\", strtonum(\"0x\" \$2)}"
