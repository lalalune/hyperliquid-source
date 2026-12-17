#!/usr/bin/env bash
set -eu
out=work/risk-indexmap-goe-cfi
cargo +1.95.0 rustc --manifest-path src/node115-risk-indexmap-get-or-err/Cargo.toml --offline --locked --release --bin risk_get_or_err --target-dir "$out" -q -- --emit=obj
obj=$(ls "$out"/release/deps/risk_get_or_err-*.o)
echo "built FDE rows (pc ranges are section-relative)"
readelf --debug-dump=frames-interp "$obj" | awk '/FDE/{p=0} /pc=0+\.\.0+(bf|b8)$/{p=1} p'
echo "target FDE rows"
readelf --debug-dump=frames-interp artifacts/node/115/hl-node | awk '/FDE/{p=0} /pc=0+3c068c0\.\.|pc=0+3c06b50\./{p=1} p'
