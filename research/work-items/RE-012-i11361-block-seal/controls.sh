#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Ten faults in the Rust code; each must fail the block test. Run from the repository root.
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
VIEW=src/evm-rpc/src/block_view.rs TX=src/evm-rpc/src/system_tx.rs STORE=src/hl-node/src/evm_blocks.rs
fault $VIEW 'if tx_type == 0 { Vec::new() }' 'if tx_type < 9 { Vec::new() }' "a typed receipt without its type"
fault $VIEW 'node.len() < 32' 'node.len() < 33' "a node of 32 bytes in its parent"
fault $VIEW 'rlp_encode_u64(&mut key, index as u64);' 'key.push(index as u8);' "the plain index as key of the trie"
fault $VIEW 'vec![0xc0, 0xc0]].concat()' 'vec![0xc0]].concat()' "no withdrawals in the size"
fault $VIEW 'rlp_encode_length(&mut list, raw.len(), 0x80);' '' "a typed transaction without its length in the size"
fault $TX 'legacy_v(t.chain_id, signature.y_parity));' 'legacy_v(t.chain_id, false));' "a legacy v without the parity"
fault $STORE 'cap.saturating_sub(base).min(fee.max_priority_fee_per_gas)' 'fee.max_priority_fee_per_gas' "a price above the cap"
fault $STORE 'let time = of_block.then_some(block.timestamp);' 'let time = None;' "no blockTimestamp"
fault $STORE 'leaves.push(encode_receipt(kind, success, receipt.cumulative_gas_used,' 'leaves.push(encode_receipt(kind, success, receipt.gas_used,' "the gas of one transaction in its receipt"
fault $STORE 'if txs.clone().any(|tx| tx.signing != TxSigning::default()) {' 'if false {' "a checkpoint without the signatures"
exit $status
