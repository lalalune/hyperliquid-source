#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Three faults in the Rust code; each must fail a test. Run from the repository root.
set -u
E="env CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=work/target cargo test --offline --locked"
NODE="$E --manifest-path src/hl-node/Cargo.toml --test evm_simulation_context"
EVM="$E --manifest-path src/evm/Cargo.toml --lib block_hash"
fault() {
    local test=$1 file=$2 from=$3 to=$4 name=$5
    cp "$file" "$file.orig" || exit 2
    python3 - "$file" "$from" "$to" <<'PY' || { mv "$file.orig" "$file"; exit 2; }
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert old in text, old
open(path, "w").write(text.replace(old, new))
PY
    # A fault that does not compile proves nothing.
    if ! $test --no-run >/dev/null 2>&1; then echo "control $name: DOES NOT BUILD"; status=1
    elif $test >/dev/null 2>&1; then echo "control $name: NOT rejected"; status=1
    else echo "control $name: rejected"; fi
    mv "$file.orig" "$file"
    touch "$file"
}
status=0
fault "$NODE" src/evm/src/db_adapter.rs "keccak256(number.to_string().as_bytes())" "{ let _ = number; [0; 32] }" "a missing hash is zero"
fault "$NODE" src/evm/src/db_adapter.rs "keccak256(number.to_string().as_bytes())" "keccak256(&number.to_be_bytes())" "the number is hashed as bytes"
fault "$EVM" src/evm/src/fork_state.rs "<= crate::db_adapter::BLOCK_HASH_WINDOW" "< crate::db_adapter::BLOCK_HASH_WINDOW" "only 256 hashes are kept"
exit $status
