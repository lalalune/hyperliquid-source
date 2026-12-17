#!/usr/bin/env bash
set -eu
out=work/risk-question-add-cfi
cargo +1.95.0 rustc --manifest-path src/node115-risk-question-add/Cargo.toml --offline --locked --release --bin risk_question_add --target-dir "$out" -q -- -C save-temps
obj=$(grep -l 11add_outcome17h "$out"/release/deps/risk_question_add-*.risk_question_add.*-cgu.*.rcgu.o)
echo "built FDE rows (pc ranges are section-relative)"
readelf --debug-dump=frames-interp "$obj" | awk "/FDE/{p=0} /pc=0+\.\.0+1be$/{p=1} p"
echo "target FDE rows"
readelf --debug-dump=frames-interp artifacts/node/115/hl-node | awk "/FDE/{p=0} /pc=0+3c093d0\./{p=1} p"
