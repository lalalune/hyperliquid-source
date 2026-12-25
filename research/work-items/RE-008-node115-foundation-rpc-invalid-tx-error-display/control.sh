#!/usr/bin/env bash
# Negative control, from the repository root. Copies the packet to a scratch directory, drops the
# inline(never) on the stand-in revert Display (so ThinLTO inlines it into the transparent arm, where the
# target tail-jumps through GOT slot 0x64ec268 to its own function 0x5bd84e0) and prints the size of
# the rebuilt validation-error Display. Never runs binaries.
set -eu
p=research/work-items/RE-008-node115-foundation-rpc-invalid-tx-error-display
root=$PWD
tmp=$(mktemp -d "${TMPDIR:-/tmp}/rite-control.XXXXXX")
trap "rm -rf $tmp" EXIT
cp -r "$p"/. "$tmp"/
sed -i "/inline(never)/d" "$tmp/revert/src/lib.rs"
sed -i "s#../../../src/#$root/src/#" "$tmp/Cargo.toml"
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$tmp/target" cargo +1.95.0 rustc --bin rpc-invalid-tx-error-display \
    --release --offline --locked --manifest-path "$tmp/Cargo.toml" -- -C link-arg=-Wl,--emit-relocs >/dev/null 2>&1
nm -S "$tmp/target/release/rpc-invalid-tx-error-display" | grep "probe..RpcInvalidTransactionError.*Display" | awk "{print \"control size\", strtonum(\"0x\" \$2)}"
