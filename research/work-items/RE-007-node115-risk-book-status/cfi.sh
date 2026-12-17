#!/usr/bin/env bash
set -eu
out=work/risk-book-status-cfi
cargo +1.95.0 rustc --manifest-path src/node115-risk-book-status/Cargo.toml --offline --locked --release --bin risk_book_status --target-dir "$out" -q -- --emit=obj
obj=$(ls "$out"/release/deps/risk_book_status-*.o)
echo "built FDE rows (pc ranges are section-relative)"
readelf --debug-dump=frames-interp "$obj" | awk '/FDE/{p=0} /pc=0+\.\.0+(1ce)$/{p=1} p'
echo "target FDE rows"
readelf --debug-dump=frames-interp artifacts/node/115/hl-node | awk '/FDE/{p=0} /pc=0+3c0f670\./{p=1} p'
