#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Four faults in hl-node and action-wire; each must fail the tests. Run from the repository root.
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
    elif $T >/dev/null 2>&1; then echo "control $name: NOT rejected"; status=1
    else echo "control $name: rejected"; fi
    mv "$file.orig" "$file"
    touch "$file"
}
status=0
fault $D/rpc_params.rs "const JSONRPC_TRANSACTION_REJECTED: i32 = -32003;" "const JSONRPC_TRANSACTION_REJECTED: i32 = -32000;" "one code for every failure"
fault $D/evm_call.rs "Halt::InvalidOpcode(0xfe) =>" "Halt::InvalidOpcode(0xef) =>" "wrong opcode is INVALID"
fault src/action-wire/src/error_display/record/ethereum.rs "panic: unknown code (0x{digits})" "panic: unknown code (0x{digits:0>2})" "padded unknown panic code"
fault $D/evm_call.rs "        decimal(have)," "        decimal(want)," "amounts swapped"
exit $status
