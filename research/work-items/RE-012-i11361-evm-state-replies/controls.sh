#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Seven faults in the Rust code; each must fail the test. Run from the repository root.
set -u
T="env CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=work/target cargo test --offline --locked -j 4 --manifest-path src/hl-node/Cargo.toml --lib evm_state"
fault() {
    local file=$1 from=$2 to=$3 name=$4
    cp "$file" "$file.orig" || exit 2
    python3 - "$file" "$from" "$to" <<'PY' || { mv "$file.orig" "$file"; exit 2; }
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert old in text, old
open(path, "w").write(text.replace(old, new, 1))
PY
    # A fault that does not compile proves nothing.
    if ! $T --no-run >/dev/null 2>&1; then echo "control $name: DOES NOT BUILD"; status=1
    elif $T >/dev/null 2>&1; then echo "control $name: NOT rejected"; status=1
    else echo "control $name: rejected"; fi
    mv "$file.orig" "$file"
    touch "$file"
}
status=0
S=src/hl-node/src/http_server.rs P=src/hl-node/src/http_server/state_params.rs
fault $S 'eng.evm_account_nonce(&address).unwrap_or(0)' 'eng.evm_account_nonce(&address).or_else(|| eng.user_nonce(&address)).unwrap_or(0)' "the nonce of L1 actions"
fault $S 'eng.evm_account_nonce(&address).and_then(|_| eng.evm_storage_slot(address, slot))' 'eng.evm_storage_slot(address, slot)' "a slot without an account"
fault $S 'method == "eth_bigBlockGasPrice"' 'method != "eth_bigBlockGasPrice"' "the other parent"
fault $P '["null", "[]"].contains(&raw)' '["null", "[]", "[ ]"].contains(&raw)' "no parameters in [ ]"
fault $P 'Ok(Some(_)) => Err(length(N + 1))' 'Ok(Some(_)) => Err(length(N))' "another length of a long array"
fault $P '"blockHash" if number || hash' '"blockHash" if hash' "a number and a hash"
fault $P '        params.read::<Option<Block>>()?;
        Ok(address)' '        Ok(address)' "a block that is not decoded"
exit $status
