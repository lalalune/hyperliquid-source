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
check "the time is not shown" deployed_dexs.rs 'state.gm), state.fs, state.lct)' 'state.gm), state.fs, None)'
check "blocked is disabled" deployed_dexs.rs 'GrowthMode::Blocked => PerpGrowthMode::Blocked' 'GrowthMode::Blocked => PerpGrowthMode::Disabled'
check "minutes without the hours removed" deployed_dexs.rs 'at.secs / 60 % 60' 'at.secs / 60'
check "bounds as units" deployed_dexs.rs 'wire_amount(usd(tier.lower_bound))' 'wire_amount(tier.lower_bound as f64)'
check "the settings of the asset before" deployed_dexs.rs '*asset == id' '*asset + 1 == id'
