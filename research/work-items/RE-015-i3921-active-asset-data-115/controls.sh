#!/bin/bash
# Source faults in the info-api activeAssetData writer and handler: each must fail active_asset_data_115.
# Restores the file after each one. Run from the repository root.
set -u
T="env CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml --test active_asset_data_115"
mkdir -p work
fault() {
    cp "$1" work/control.orig
    python3 - "$1" "$2" "$3" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2].encode().decode("unicode_escape"), sys.argv[3]
s = open(path).read()
assert s.count(old) == 1, old
open(path, "w").write(s.replace(old, new))
PY
}
check() {
    if $T 2>&1 | grep -q "test result: FAILED"; then echo "control $2: rejected"; else echo "control $2: SURVIVED"; fi
    cp work/control.orig "$1"
}
X=src/info-api/src/response/extended.rs
H=src/info-api/src/handler.rs
# markPx written as a bare number (0x2ebfd30 writes the f64 as a string).
fault $X 'out.push_str(r#"],"markPx":"#);\n        write_json_str(&mut out, &self.mark_px);' 'out.push_str(r#"],"markPx":"#); out.push_str(&self.mark_px);'
check $X mark-px-unquoted
# maxTradeSzs first element repeated (0x2ebdee0 writes both f64 of the pair at +0x28/+0x30).
fault $X 'write_json_str(&mut out, &self.max_trade_szs[0]);' 'write_json_str(&mut out, &self.max_trade_szs[1]);'
check $X max-trade-pair-order
# availableToTrade key misspelt (the node's key 0x452e70 is 16 bytes).
fault $X 'out.push_str(r#"],"availableToTrade":["#);' 'out.push_str(r#"],"availableToTrades":["#);'
check $X available-key
# Cross leverage value quoted (0x2f061b0 writes the u32 as a number).
fault $X 'let _ = write!(out, r#"{{"type":"cross","value":{value}}}"#);' 'let _ = write!(out, r#"{{"type":"cross","value":"{value}"}}"#);'
check $X cross-value-quoted
# The handler looks the coin up in another spelling and answers the default.
fault $H '.get(&(user, coin.clone()))' '.get(&(user, coin.to_uppercase()))'
check $H handler-coin-key
git diff --stat -- $X $H
echo controls done
