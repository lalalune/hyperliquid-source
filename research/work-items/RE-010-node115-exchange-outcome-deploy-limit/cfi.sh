#!/usr/bin/env bash
set -eu
out=work/exchange-outcome-deploy-limit-cfi
cargo +1.95.0 rustc --manifest-path src/node115-exchange-outcome-deploy-limit/Cargo.toml --offline --locked --release --bin exchange_outcome_deploy_limit --target-dir "$out" -q -- -C save-temps 2>/dev/null
echo "built FDE rows (pc ranges are section-relative)"
for obj in "$out"/release/deps/exchange_outcome_deploy_limit-*.exchange_outcome_deploy_limit.*-cgu.*.rcgu.o; do readelf --debug-dump=frames-interp "$obj"; done | awk "/FDE|CIE|Contents/{p=0} /pc=0+\.\.0+1dc$/{p=1} p"
echo "target FDE rows"
readelf --debug-dump=frames-interp artifacts/node/115/hl-node | awk "/FDE|CIE|Contents/{p=0} /pc=0+3c0a180\./{p=1} p"
