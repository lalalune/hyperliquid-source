#!/bin/bash
# Source faults in the info-api position writer and handler: each must fail asset_positions_115.
# Restores the file after each one. Run from the repository root.
set -u
T="env CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml --test asset_positions_115"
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
W=src/info-api/src/response.rs
H=src/info-api/src/handler.rs
# maxLeverage written as a string (the node's 0x2ec0710 writes the byte as a number).
fault $X '"maxLeverage":{},' '"maxLeverage":"{}",'
check $X max-leverage-quoted
# sinceOpen and sinceChange swapped (0x2f182e0 reads +0x70, +0x78, +0x80 in key order).
fault $X 'wire_amount(row.funding_since_open),\n            wire_amount(row.funding_since_change),' 'wire_amount(row.funding_since_change), wire_amount(row.funding_since_open),'
check $X funding-swapped
# entryPx always null (0x2ec4170 writes the value when the tag byte at +0 is set).
fault $X 'write_opt_str(&mut out, v.entry_price.map(wire_amount).as_deref());' 'write_opt_str(&mut out, None);'
check $X entry-always-null
# liquidationPx taken from the entry price (0x2f06ca8 reads the Option at +0x10).
fault $X 'write_opt_str(&mut out, row.liquidation_price.map(wire_amount).as_deref());' 'write_opt_str(&mut out, v.entry_price.map(wire_amount).as_deref());'
check $X liquidation-from-entry
# Isolated leverage tag named differently (0x2f061b0 writes the 8-byte key "isolated").
fault $X '"type":"isolated"' '"type":"Isolated"'
check $X isolated-name
# Flat rows written (the info-api writer folds the producer's flat filter).
fault $X 'if v.signed_size == 0.0 {\n            continue;\n        }' ''
check $X flat-row-written
# Negative zero kept as "-0.0" (the node writes "0.0" for -0.0 and -4e-11).
fault $W 'if text == "-0.0" {' 'if false {'
check $W negative-zero-kept
# The handler drops the stored positions.
fault $H 'asset_positions: positions.unwrap_or_default(),' 'asset_positions: Vec::new(),'
check $H handler-drops-positions
git diff --stat -- $X $W $H
echo controls done
