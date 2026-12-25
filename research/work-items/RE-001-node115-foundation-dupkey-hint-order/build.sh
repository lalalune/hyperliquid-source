#!/bin/bash
# build.sh OUT: patch a copy of the RE-001-node115-foundation-dupkey-visitors-p05 harness and compile it. Static objects
# only, nothing is run. OUT is two levels below the repository root (work/hint), so OUT/src/h is as deep as the
# original harness and its relative vendor paths stay valid.
set -euo pipefail
root=$PWD; p=research/work-items/RE-001-node115-foundation-dupkey-hint-order; out=$1
rm -rf "$out/src" "$out/hint" "$out/target"; mkdir -p "$out/src" "$out/hint"
cp -r research/work-items/RE-001-node115-foundation-dupkey-visitors-p05/harness "$out/src/h"
(cd "$out/src/h" && patch -s -p1 <"$root/$p/hint.patch")
export CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps"
cargo +1.95.0 build -j "${JOBS:-4}" --release --offline --locked --workspace --manifest-path "$out/src/h/Cargo.toml" \
  --target-dir "$root/$out/target" >"$out/log" 2>&1
find "$out/target/release/deps" -name 'hl_node115_p05_dupkey*.hl_node115_p05_dupkey*.rcgu.o.rcgu.o' -exec cp -t "$out/hint" {} +
rm -rf "$out/target" "$out/src"
echo "hint $(ls "$out/hint" | wc -l)"
