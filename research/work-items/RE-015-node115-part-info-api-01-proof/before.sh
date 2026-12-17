#!/bin/bash
set -euo pipefail
base=1ea8993f74015a72e62f4db038bac89fd5754044
scratch=$(mktemp -d work/outcome-before.XXXXXXXX)
git archive "$base" src/info-api | tar -x -C "$scratch"
for dep in node115-chain-name-codec node115-spot-mark-codec global-constants node115-json-error-position node115-json-string-scanner node115-replica-response-json node115-risk-candidate-scan; do
    ln -s "$PWD/src/$dep" "$scratch/src/$dep"
done
cat >"$scratch/src/info-api/tests/before.rs" <<'RS'
use info_api::response::extended::{OutcomeMetaSnapshot, OutcomeSpecEntry};
#[test]
fn before() {
    let mut meta = OutcomeMetaSnapshot::default();
    println!("base empty {}", meta.to_json());
    meta.outcomes.push(OutcomeSpecEntry {
        outcome: 1, name: String::new(), description: String::new(),
        side_specs: vec![], quote_token: "USDC".into(), venue: None,
        deployer_fee_scale: "0.0".into(),
    });
    println!("base zeros {}", meta.to_json());
}
RS
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$scratch/src/info-api/Cargo.toml" --test before -- --nocapture | grep '^base '
