#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Seven faults in the Rust code; each must fail the block test. Run from the repository root.
set -u
T="env CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test evm_block_seal"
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
STORE=src/hl-node/src/evm_blocks.rs VIEWS=src/hl-node/src/http_server/evm_rpc_views.rs HANDLERS=src/evm-rpc/src/handlers.rs
fault $STORE '            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
        }' '            blob_gas_used: None,
            excess_blob_gas: None,
        }' "a header without blob gas"
fault $STORE '            excess_blob_gas: Some(0),
        }' '            excess_blob_gas: None,
        }' "a header without excess blob gas"
fault $STORE 'cumulative_gas_used: receipt.cumulative_gas_used' 'cumulative_gas_used: receipt.gas_used' "the gas of one transaction as that of the block"
fault $VIEWS 'filter_block_hash.is_some_and(|hash| hash != block.hash)' 'filter_block_hash.is_some()' "no logs for a block hash"
fault $VIEWS 'log_index = log_index.saturating_add(1);' '' "every log with index 0"
fault $VIEWS 'block_timestamp: Some(block.timestamp),' 'block_timestamp: None,' "a log without the time of its block"
fault $HANDLERS '.saturating_sub(prior_cumulative)' '.saturating_sub(0)' "the gas of the block so far as that of a transaction"
exit $status
