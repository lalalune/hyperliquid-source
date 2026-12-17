#!/usr/bin/env bash
set -eu
out=work/risk-question-rmp-cfi
cargo +1.95.0 rustc --manifest-path src/node115-risk-question-rmp/Cargo.toml --offline --locked --release --bin risk_question_rmp --target-dir "$out" -q -- -C save-temps
echo "built FDE rows (pc ranges are section-relative)"
for obj in "$out"/release/deps/risk_question_rmp-*.risk_question_rmp.*-cgu.*.rcgu.o; do readelf --debug-dump=frames-interp "$obj"; done | awk "/FDE|CIE|Contents/{p=0} /pc=0+\.\.0+(110|1c1|1fb|30d|34b)$/{p=1} p"
echo "target FDE rows"
readelf --debug-dump=frames-interp artifacts/node/115/hl-node | awk "/FDE|CIE|Contents/{p=0} /pc=0+(3c057a0|3c03730|3c0bfe0|3c03900|3c0c360|3c055a0)\./{p=1} p"
