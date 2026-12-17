#!/usr/bin/env bash
set -eu
out=work/risk-question-settle-cfi
cargo +1.95.0 rustc --manifest-path src/node115-risk-question-settle/Cargo.toml --offline --locked --release --bin risk_question_settle --target-dir "$out" -q -- -C save-temps
obj=$(grep -l 6settle17h "$out"/release/deps/risk_question_settle-*.risk_question_settle.*-cgu.*.rcgu.o)
echo "built FDE rows (pc ranges are section-relative)"
readelf --debug-dump=frames-interp "$obj" | awk "/FDE/{p=0} /pc=0+\.\.0+28a$/{p=1} p"
echo "target FDE rows"
readelf --debug-dump=frames-interp artifacts/node/115/hl-node | awk "/FDE/{p=0} /pc=0+3c08e50\./{p=1} p"
