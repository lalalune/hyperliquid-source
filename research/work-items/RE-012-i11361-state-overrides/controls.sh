#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Six faults in hl-node; each must fail the tests. Run from the repository root.
set -u
T="env CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test evm_simulation_context"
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
    elif $T state_overrides >/dev/null 2>&1; then echo "control $name: NOT rejected"; status=1
    else echo "control $name: rejected"; fi
    mv "$file.orig" "$file"
    touch "$file"
}
status=0
fault $D/state_overrides.rs "(Some(slots), None) => (true," "(Some(slots), None) => (false," "state keeps the old storage"
fault $D/state_overrides.rs "(info.is_empty() && !slots.is_empty()," "(false," "new slots of an empty account keep the old storage"
fault $D/state_overrides.rs "code.len() != 23" "code.len() < 23" "long delegation accepted"
fault $D/state_overrides.rs " deny_unknown_fields," "" "unknown field ignored"
fault $D/evm_call.rs "self.overlay.codes.get(code_hash)" "self.overlay.codes.get(&KECCAK_EMPTY)" "overridden code not used"
fault $D/rpc_params.rs "Self::InvalidParams | Self::InvalidOverride(_) => (JSONRPC_INVALID_PARAMS, String::new())," "Self::InvalidParams => (JSONRPC_INVALID_PARAMS, String::new()), Self::InvalidOverride(_) => (JSONRPC_SERVER_ERROR, String::new())," "wrong error code"
exit $status
