#!/usr/bin/env bash
# Negative control, from the repository root. Copies the packet to a scratch directory, removes the
# jemalloc global allocator (so String drops call the system free instead of the sized jemalloc
# deallocation the target uses) and prints the size of the rebuilt Display. Never runs binaries.
set -eu
p=research/work-items/RE-008-node115-foundation-rpc-revert-error-display
root=$PWD
tmp=$(mktemp -d "${TMPDIR:-/tmp}/rre-control.XXXXXX")
trap "rm -rf $tmp" EXIT
cp -r "$p"/. "$tmp"/
sed -i "/global_allocator/d; /static ALLOC/d" "$tmp/src/main.rs"
sed -i "s#../../../src/#$root/src/#" "$tmp/Cargo.toml"
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$tmp/target" cargo +1.95.0 rustc --bin rpc-revert-error-display \
    --release --offline --locked --manifest-path "$tmp/Cargo.toml" -- -C link-arg=-Wl,--emit-relocs >/dev/null 2>&1
nm -S "$tmp/target/release/rpc-revert-error-display" | grep "probe..RevertError.*Display" | awk "{print \"control size\", strtonum(\"0x\" \$2)}"
