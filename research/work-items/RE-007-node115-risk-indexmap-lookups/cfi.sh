#!/usr/bin/env bash
set -eu
out=work/risk-indexmap-cfi
cargo +1.95.0 rustc --manifest-path src/node115-risk-indexmap-lookups/Cargo.toml --offline --locked --release --bin risk_lookup --target-dir "$out" -q -- --emit=obj
obj=$(ls "$out"/release/deps/risk_lookup-*.o)
echo "built FDE rows (pc ranges are section-relative)"
readelf --debug-dump=frames-interp "$obj" | awk '/FDE/{p=0} /pc=0+\.\.0+(85|a8)$/{p=1} p'
echo "target FDE rows"
readelf --debug-dump=frames-interp artifacts/node/115/hl-node | awk '/FDE/{p=0} /pc=0+3c06c10\.\.|pc=0+3c048f0\./{p=1} p'
