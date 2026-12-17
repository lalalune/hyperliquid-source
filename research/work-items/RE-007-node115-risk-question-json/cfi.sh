#!/usr/bin/env bash
set -eu
out=work/risk-question-json-cfi
cargo +1.95.0 rustc --manifest-path src/node115-risk-question-json/Cargo.toml --offline --locked --release --bin risk_question_json --target-dir "$out" -q -- -C save-temps
echo "built FDE rows (pc ranges are section-relative)"
for obj in "$out"/release/deps/risk_question_json-*.risk_question_json.*-cgu.*.rcgu.o; do readelf --debug-dump=frames-interp "$obj"; done | awk "/FDE|CIE|Contents/{p=0} /pc=0+\.\.0+(14b|176|23d|17c)$/{p=1} p"
echo "target FDE rows"
readelf --debug-dump=frames-interp artifacts/node/115/hl-node | awk "/FDE|CIE|Contents/{p=0} /pc=0+(3c03c10|3c05360|3c0c1e0|3c050b0)\./{p=1} p"
