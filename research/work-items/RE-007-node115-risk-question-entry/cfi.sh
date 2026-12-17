#!/usr/bin/env bash
set -eu
out=work/risk-question-entry-cfi
cargo +1.95.0 rustc --manifest-path src/node115-risk-question-entry/Cargo.toml --offline --locked --release --bin risk_question_entry --target-dir "$out" -q -- -C save-temps 2>/dev/null
echo "built FDE rows (pc ranges are section-relative)"
for obj in "$out"/release/deps/risk_question_entry-*.risk_question_entry.*-cgu.*.rcgu.o; do readelf --debug-dump=frames-interp "$obj"; done | awk "/FDE|CIE|Contents/{p=0} /pc=0+\.\.0+(6d9|767|3bb|206)$/{p=1} p"
echo "target FDE rows"
readelf --debug-dump=frames-interp artifacts/node/115/hl-node | awk "/FDE|CIE|Contents/{p=0} /pc=0+(4649b80|466e1a0|464fb00|465cac0|465e1c0|4658ca0|465a9e0|4648350|4491020)\./{p=1} p"
