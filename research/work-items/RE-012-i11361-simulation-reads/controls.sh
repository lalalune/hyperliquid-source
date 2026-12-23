#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Four faults in hl-node; each must fail the tests. Run from the repository root.
set -u
T="env CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test evm_simulation_context"
R=src/hl-node/src/engine/read_precompiles.rs
fault() {
    local file=$1 from=$2 to=$3 name=$4
    cp "$file" "$file.orig" || exit 2
    python3 - "$file" "$from" "$to" <<'PY' || { mv "$file.orig" "$file"; exit 2; }
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert text.count(old) == 1, old
open(path, "w").write(text.replace(old, new))
PY
    # A fault that does not compile proves nothing.
    if ! $T --no-run >/dev/null 2>&1; then echo "control $name: DOES NOT BUILD"; status=1
    elif $T read >/dev/null 2>&1; then echo "control $name: NOT rejected"; status=1
    else echo "control $name: rejected"; fi
    mv "$file.orig" "$file"
    touch "$file"
}
status=0
fault $R "[row.total, row.hold, row.entry_ntl]" "[row.total, row.entry_ntl, row.hold]" "spot words in another order"
fault $R "*token < spot.tokens.len()" "*token <= spot.tokens.len()" "one token too many"
fault $R "self.missing.set(true);" "" "missing state reported as a failed precompile"
fault src/hl-node/src/engine.rs "[delegated, available, pending.pending_wei, pending.pending_count]" "[available, delegated, pending.pending_wei, pending.pending_count]" "free and delegated stake swapped"
exit $status
