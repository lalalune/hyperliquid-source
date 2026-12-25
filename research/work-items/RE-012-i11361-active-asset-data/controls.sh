#!/bin/bash
# Source faults: each must fail a test. Run from the repository root.
set -eu
D=src/hl-node/src
check() {
    cp "$D/$2" "$D/$2.orig"
    python3 - "$D/$2" "$3" "$4" <<'PY'
import sys
name, old, new = sys.argv[1:]
text = open(name).read()
assert text.count(old) == 1, old
open(name, "w").write(text.replace(old, new))
PY
    log=$(cargo test --offline --locked --no-fail-fast --manifest-path src/hl-node/Cargo.toml --lib -- active_asset 2>&1) || true
    mv "$D/$2.orig" "$D/$2"
    touch "$D/$2"
    case "$log" in
        *"test result: FAILED"*) echo "$1: rejected" ;;
        *"test result: ok"*) echo "$1: NOT NOTICED" ;;
        *) echo "$1: did not build" ;;
    esac
}
check "the default leverage is not capped" http_server/active_asset_data.rs '.max_leverage.min(20).into();' '.max_leverage.into();'
check "an asset of a created DEX is always cross" http_server/active_asset_data.rs 'if record.flag == 0' 'if record.flag <= 2'
check "the price of the first lane" http_server/active_asset_data.rs 'lanes[1].values[0]' 'lanes[0].values[0]'
check "the price has 5 decimals" http_server/active_asset_data.rs 'POWERS[usize::from(6 - record.decimals)]' 'POWERS[usize::from(5 - record.decimals)]'
check "a price of 0 is answered" http_server/active_asset_data.rs 'if price == 0 || i64' 'if i64'
check "available to trade is not floored" http_server/active_asset_data.rs 'value.saturating_sub(required).max(0)' 'value.saturating_sub(required).max(1)'
