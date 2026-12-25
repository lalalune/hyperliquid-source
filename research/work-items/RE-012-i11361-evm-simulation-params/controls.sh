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
    log=$(cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib simulation_params_tests 2>&1) || true
    mv "$D/$2.orig" "$D/$2"
    touch "$D/$2"
    case "$log" in
        *"test result: FAILED"*) echo "$1: rejected" ;;
        *"test result: ok"*) echo "$1: NOT NOTICED" ;;
        *) echo "$1: did not build" ;;
    esac
}
check "a type may have two bytes" call_params.rs 'kind: Option<Quantity<1>>' 'kind: Option<Quantity<2>>'
check "v counts before yParity" call_params.rs 'y_parity.or(v)' 'v.or(y_parity)'
check "five topics" call_params.rs 'topics.len() > positions.len()' 'topics.len() > positions.len() + 1'
check "a null among addresses is dropped" call_params.rs '.map(|value| Some(value?.0)).collect()' '.map(|value| Some(value?.0)).filter(Option::is_some).collect()'
check "a filter with a hash and a range" call_params.rs 'if from.is_some() || to.is_some()' 'if from.is_some() && to.is_some()'
