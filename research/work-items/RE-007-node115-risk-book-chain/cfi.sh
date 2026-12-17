#!/usr/bin/env bash
set -eu
out=work/risk-book-chain-cfi
cargo +1.95.0 rustc --manifest-path src/node115-risk-book-chain/Cargo.toml --offline --locked --release --bin risk_book_chain --target-dir "$out" -q -- --emit=obj
obj=$(ls "$out"/release/deps/risk_book_chain-*.o)
echo "built FDE rows (pc ranges are section-relative)"
readelf --debug-dump=frames-interp "$obj" | awk '/FDE/{p=0} /pc=0+\.\.0+(19a)$/{p=1} p'
echo "target FDE rows"
readelf --debug-dump=frames-interp artifacts/node/115/hl-node | awk '/FDE/{p=0} /pc=0+3c09af0\./{p=1} p'
