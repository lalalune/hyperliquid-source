#!/usr/bin/env bash
set -eu
out=work/risk-question-template-cfi
cargo +1.95.0 rustc --manifest-path src/node115-risk-question-template/Cargo.toml --offline --locked --release --bin risk_question_template --target-dir "$out" -q -- -C save-temps
obj=$(grep -l template_name "$out"/release/deps/risk_question_template-*.risk_question_template.*-cgu.*.rcgu.o)
echo "built FDE rows (pc ranges are section-relative)"
readelf --debug-dump=frames-interp "$obj" | awk "/FDE/{p=0} /pc=0+\.\.0+ec$/{p=1} p"
echo "target FDE rows"
readelf --debug-dump=frames-interp artifacts/node/115/hl-node | awk "/FDE/{p=0} /pc=0+3c0c7c0\./{p=1} p"
