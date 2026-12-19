#!/bin/bash
# Source faults in the info-api marginTable answer: each must fail margin_table_refusal_115.
# Restores the file after each one. Run from the repository root.
set -u
T="env CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml --test margin_table_refusal_115"
mkdir -p work
fault() {
    cp "$1" work/control.orig
    python3 - "$1" "$2" "$3" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2].encode().decode("unicode_escape"), sys.argv[3].encode().decode("unicode_escape")
s = open(path).read()
assert s.count(old) == 1, old
open(path, "w").write(s.replace(old, new))
PY
}
check() {
    if $T 2>&1 | grep -q "test result: FAILED"; then echo "control $2: rejected"; else echo "control $2: SURVIVED"; fi
    cp work/control.orig "$1"
}
H=src/info-api/src/handler.rs
E=src/info-api/src/response/extended.rs
# Unknown or long DEX names answered (the behaviour before this change).
fault $H '                if dex_name_refused(&self.snapshot.perp_dexs, &dex) {\n                    return InfoHttpResponse::service_error();\n                }\n                let table = if id' '                let table = if id'
check $H no-dex-refusal
# A missing custom id answered 200 with an empty table (the behaviour before this change).
fault $H '                        None => return InfoHttpResponse::service_error(),' '                        None => MarginTableSnapshot::default(),'
check $H missing-id-default
# Stored tables consulted below 50 (0x297c476 skips the map).
fault $H '                let table = if id < FIRST_CUSTOM_MARGIN_TABLE_ID {' '                let table = if id < FIRST_CUSTOM_MARGIN_TABLE_ID && !self.snapshot.margin_tables.contains_key(&(dex.clone(), id)) {'
check $H stored-below-50
# Bound off by one (cmp $0x32 at 0x297c476).
fault $E 'pub const FIRST_CUSTOM_MARGIN_TABLE_ID: u32 = 50;' 'pub const FIRST_CUSTOM_MARGIN_TABLE_ID: u32 = 51;'
check $E bound
# Built-in table 0 given a tier (0x38dfb50 leaves slot 0 empty).
fault $E '    if id != 0 {\n        table.margin_tiers.push' '    if id != 99 {\n        table.margin_tiers.push'
check $E builtin-zero
git diff --stat -- $H $E
echo controls done
