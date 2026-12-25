#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Faults in the Rust code of migrateDexQuoteToken; each must fail a test. Run from the repository root.
set -u
T="env CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=work/target cargo test --offline --locked -j 4 --manifest-path src/hl-node/Cargo.toml --lib deployment_tests::migration"
M=src/hl-node/src/perp_deploy/migration.rs P=src/hl-node/src/perp_deploy.rs
status=0 count=0
fault() {
    local file=$1 name=$2 from=$3 to=$4
    cp "$file" "$file.orig" || exit 2
    python3 - "$file" "$from" "$to" <<'PY' || { mv "$file.orig" "$file"; exit 2; }
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert text.count(old) == 1, (text.count(old), old)
open(path, "w").write(text.replace(old, new))
PY
    # A fault that does not compile proves nothing.
    if ! $T --no-run >/dev/null 2>&1; then echo "control $name: DOES NOT BUILD"; status=1
    elif $T >/dev/null 2>&1; then echo "control $name: NOT rejected"; status=1
    else echo "control $name: rejected"; count=$((count + 1)); fi
    mv "$file.orig" "$file"
    touch "$file"
}
fault $M "start price from the oracle lane" 'lanes[1].values[0]' 'lanes[0].values[0]'
fault $M "table 50 copied too" '*id > 50' '*id >= 50'
fault $M "count of reserve deployments not copied" 'state.n_reserve_deployments_used = used;' 'let _ = used;'
fault $M "a new DEX that can migrate" 'state.m = true;' 'state.m = false;'
fault $M "old DEX in its state while the new one is made" 'set_state(&mut self.registry, pdi, DisabledState::M)?;' ''
fault $M "state not put back after a refusal" 'set_state(&mut self.registry, pdi, DisabledState::UserDisabled)?;' ''
fault $M "a disabled quote token refused" '== Some(&0)' '.is_some()'
fault $M "new name of 101 bytes" 'new_name.len() > 100' 'new_name.len() > 101'
fault $M "migrated DEX not refused" 'if state.m {' 'if false {'
fault $P "Star flag of the new DEX not selected" 'new_star = Some(AdmissionKey::Explicit(schema.star));' 'new_star = None;'
echo "$count faults rejected"
exit $status
