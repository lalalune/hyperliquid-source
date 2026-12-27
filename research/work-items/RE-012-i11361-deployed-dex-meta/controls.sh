#!/bin/bash
# Source faults: each must fail the comparison with vectors.json. Run from the repository root.
set -eu
D=src/hl-node/src/http_server
check() {
    cp "$D/$2" "$D/$2.orig"
    python3 - "$D/$2" "$3" "$4" <<'PY'
import sys
name, old, new = sys.argv[1:]
text = open(name).read()
assert text.count(old) == 1, old
open(name, "w").write(text.replace(old, new))
PY
    log=$(cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib deployment_tests::info 2>&1) || true
    mv "$D/$2.orig" "$D/$2"
    touch "$D/$2"
    case "$log" in
        *"test result: FAILED"*) echo "$1: rejected" ;;
        *"test result: ok"*) echo "$1: NOT NOTICED" ;;
        *) echo "$1: did not build" ;;
    esac
}
check "a built-in table 51" deployed_dexs.rs 'if id >= FIRST_CUSTOM_MARGIN_TABLE_ID {' 'if id > FIRST_CUSTOM_MARGIN_TABLE_ID + 1 {'
check "no tiers count as 1" deployed_dexs.rs 'map_or(3,' 'map_or(1,'
check "a Star DEX has the scale 1" deployed_dexs.rs '(PerpGrowthMode::Enabled, 5.0, None)' '(PerpGrowthMode::Enabled, 1.0, None)'
check "the halted assets are those of the first created DEX" deployed_dexs.rs 'let first = slot.pdi.0 as u64 * ASSETS_PER_DEX;' 'let first = ASSETS_PER_DEX;'
check "noCross is strictIsolated" deployed_dexs.rs '1 => PerpMarginMode::NoCross,' '1 => PerpMarginMode::StrictIsolated,'
