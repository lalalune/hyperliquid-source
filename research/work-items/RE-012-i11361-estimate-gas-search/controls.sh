#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Four faults in hl-node; each must fail the tests. Run from the repository root.
set -u
T="env CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test evm_call_and_estimate_gas"
D=src/hl-node/src/http_server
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
    elif $T -- gas_search eth_estimate_gas >/dev/null 2>&1; then echo "control $name: NOT rejected"; status=1
    else echo "control $name: rejected"; fi
    mv "$file.orig" "$file"
    touch "$file"
}
# Without a fault the same tests pass.
$T -- gas_search eth_estimate_gas >/dev/null 2>&1 || { echo "the unchanged source fails"; exit 2; }
status=0
fault $D/gas_search.rs "const TOLERANCE: f64 = 0.015;" "const TOLERANCE: f64 = 0.0;" "exact search"
fault $D/gas_search.rs "const CALL_STIPEND: u64 = 2_300;" "const CALL_STIPEND: u64 = 2_301;" "stipend"
fault $D/evm_call.rs "    if plain_transfer" "    if !plain_transfer" "21000 gas tried for the wrong calls"
fault $D/evm_call.rs "if parsed.requested_gas.is_some() || parsed.fees.gas_price.is_some() =>" "if false =>" "no second run after a revert"
exit $status
