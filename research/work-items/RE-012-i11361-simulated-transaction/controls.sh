#!/bin/bash
# Source faults: each must fail the comparison with vectors.json. Run from the repository root.
set -eu
D=src/hl-node/src/http_server
check() {
    cp "$D/$2" "$D/$2.orig"
    python3 - "$D/$2" "$3" "$4" <<'PY'
import sys
name, old, new = sys.argv[1:]
text = open(name).read()
assert text.count(old) == 1, old
open(name, "w").write(text.replace(old, new))
PY
    log=$(cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib simulated_transaction_tests 2>&1) || true
    mv "$D/$2.orig" "$D/$2"
    touch "$D/$2"
    case "$log" in
        *"test result: FAILED"*) echo "$1: rejected" ;;
        *"test result: ok"*) echo "$1: NOT NOTICED" ;;
        *) echo "$1: did not build" ;;
    esac
}
check "the cap is the price" evm_call.rs 'Some(cap) => cap.min(wanted)' 'Some(cap) => cap'
check "a cap of zero is compared with the base fee" evm_call.rs 'if cap < base_fee && !(cap.is_zero() && tip.is_zero())' 'if cap < base_fee'
check "an explicit gas limit is reduced to the balance" evm_call.rs '(self.requested_gas.is_none() || self.method == "eth_estimateGas")' 'true'
check "an empty authorization list is no set-code transaction" evm_call.rs 'request.authorization_list.is_some()' 'request.authorization_list.is_some_and(|list| !list.is_empty())'
check "the chain is checked before the fees" evm_call.rs '        let block_gas = block.gas_limit;' '        self.check(&block)?; let block_gas = block.gas_limit;'
check "the price of the gas has 256 bits" evm_call.rs 'return Err(RpcError::Rejected("gas uint64 overflow".into()));' 'return Err(insufficient_funds(journal.balance(&self.caller), U256::MAX));'
