#!/usr/bin/env bash
set -eu
out=work/risk-question-outcome-cfi
cargo +1.95.0 rustc --manifest-path src/node115-risk-question-outcome/Cargo.toml --offline --locked --release --bin risk_question_outcome --target-dir "$out" -q -- --emit=obj
obj=$(ls "$out"/release/deps/risk_question_outcome-*.o)
echo "built FDE rows (pc ranges are section-relative)"
readelf --debug-dump=frames-interp "$obj" | awk '/FDE/{p=0} /pc=0+\.\.0+(1d2)$/{p=1} p'
echo "target FDE rows"
readelf --debug-dump=frames-interp artifacts/node/115/hl-node | awk '/FDE/{p=0} /pc=0+3c0a5b0\./{p=1} p'
