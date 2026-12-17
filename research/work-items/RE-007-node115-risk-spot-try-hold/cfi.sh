#!/usr/bin/env bash
set -eu
out=work/risk-try-hold-cfi
cargo +1.95.0 rustc --manifest-path src/node115-risk-spot-try-hold/Cargo.toml --offline --locked --release --bin spot_try_hold --target-dir "$out" -q -- --emit=obj
obj=$(ls "$out"/release/deps/spot_try_hold-*.o)
echo "built FDE rows (pc range is section-relative)"
readelf --debug-dump=frames-interp "$obj" | awk '/FDE/{p=0} /pc=0+\.\.0+76$/{p=1} p'
echo "target FDE rows"
readelf --debug-dump=frames-interp artifacts/node/115/hl-node | awk '/FDE/{p=0} /pc=0+3c0de20\.\./{p=1} p'
