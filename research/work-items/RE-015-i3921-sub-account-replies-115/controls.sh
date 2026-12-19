#!/bin/bash
# Source faults in the info-api writers: each must fail sub_accounts_115. Restores the file
# after each one. Run from the repository root.
set -u
T="env CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml --test sub_accounts_115"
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
S=src/info-api/src/response/spot.rs
# The earlier info-api shape: time written before assetPositions.
fault $X 'out.push_str(r#",\"assetPositions\":\"#);\n    out.push_str(&asset_positions_json(&ch.asset_positions));\n    let _ = write!(out, r#",\"time\":{}}}\"#, ch.time);' 'let _ = write!(out, r#","time":{},"assetPositions":"#, ch.time); out.push_str(&asset_positions_json(&ch.asset_positions)); out.push('"'"'}'"'"');'
check $X time-before-positions
# The earlier info-api shape: no crossMarginSummary.
fault $X 'out.push_str(r#",\"crossMarginSummary\":\"#);\n    write_margin_summary(out, &ch.cross_margin_summary);\n' ''
check $X no-cross-summary
# The earlier info-api shape: no totalMarginUsed.
fault $X 'out.push_str(r#",\"totalMarginUsed\":\"#);\n    write_json_str(out, &m.total_margin_used);\n' ''
check $X no-total-margin-used
# The earlier info-api shape: abstraction written also for 0.
fault $X 'if r.abstraction != SubAccountAbstraction::Default {' 'if true {'
check $X default-abstraction-written
# The earlier info-api shape: balances without entryNtl.
fault $S '("entryNtl", Some(row.entry_ntl)),' '("entryNtl", None),'
check $S no-entry-ntl
git diff --stat -- $X $S
echo controls done
