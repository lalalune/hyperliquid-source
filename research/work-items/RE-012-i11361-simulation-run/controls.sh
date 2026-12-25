#!/bin/bash
# Source faults: each must fail the tests. Run from the repository root.
set -eu
check() {
    cp "$2" "$2.orig"
    python3 - "$2" "$3" "$4" <<'PY'
import sys
name, old, new = sys.argv[1:]
text = open(name).read()
assert text.count(old) == 1, old
open(name, "w").write(text.replace(old, new))
PY
    log=$(cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib simulation 2>&1) || true
    mv "$2.orig" "$2"
    touch "$2"
    case "$log" in
        *"test result: FAILED"*) echo "$1: rejected" ;;
        *"test result: ok"*) echo "$1: NOT NOTICED" ;;
        *) echo "$1: did not build" ;;
    esac
}
CALL=src/hl-node/src/http_server/evm_call.rs
EVM=src/evm/src/interpreter.rs
check "BLOBHASH pushes zero" $EVM 'hash.map_or(U256::ZERO, |hash| U256::from_be_bytes(*hash))' 'hash.map_or(U256::ZERO, |_| U256::ZERO)'
check "the clock is not read" $EVM 'time.start.elapsed() >= time.limit' 'time.start.elapsed() < Duration::ZERO'
check "the cap of the blob fee is paid" $CALL 'fee.wrapping_add(blob_fee(blob_base_fee))' 'fee.wrapping_add(blob_cap)'
check "the blob base fee is what the sender must own" $CALL 'self.fees.max_blob_fee.unwrap_or(blob_base_fee)' 'blob_base_fee'
check "the blob fee wraps" $CALL '.saturating_mul(blob_gas)' '.wrapping_mul(blob_gas)'
check "seven blobs pass" $CALL 'hashes.len() > MAX_BLOBS' 'hashes.len() > MAX_BLOBS + 1'
check "a blob has 65,536 gas" $CALL 'BLOB_GAS: u128 = 131_072' 'BLOB_GAS: u128 = 65_536'
check "the limit is 5 seconds" $CALL 'TIME_LIMIT: Duration = Duration::from_millis(150)' 'TIME_LIMIT: Duration = Duration::from_secs(5)'
