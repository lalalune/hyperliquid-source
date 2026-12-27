#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Five faults in hl-node; each must fail the tests. Run from the repository root.
set -u
T="env CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test evm_simulation_context"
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
# Without a fault the same tests pass.
$T >/dev/null 2>&1 || { echo "the unchanged source fails"; exit 2; }
status=0
fault $D/evm_call.rs "number: engine.evm_head().saturating_add(1)," "number: engine.evm_head()," "head block instead of the next one"
fault $D/evm_call.rs "latest_evm_parent_gas(true)" "latest_evm_parent_gas(false)" "fee of the small-block lane"
fault $D/block_overrides.rs "unwrap_or(u64::MAX)" "unwrap_or(0)" "base fee does not saturate"
fault $D/state_params.rs 'format!("0{text}")' "text.to_string()" "64 decimal digits read as hex"
fault $D/evm_call.rs "if let Some(hash) = self.block_hashes.get(&number) {" "if let Some(hash) = self.block_hashes.get(&(number + 1)) {" "wrong key for an overridden block hash"
exit $status
