#!/bin/sh
# Five mutants of the Rust signer-weight model must fail tests/signer_weights_115.rs.
# Run from the repository root. The model files are restored afterwards.
set -u
s=src/node115-staking/src/snapshot.rs
r=src/node115-staking/src/snapshot/rank.rs
v=src/node115-staking/src/validator_lifecycle.rs
for f in $s $r $v; do cp "$f" "$f.orig"; done
trap 'for f in $s $r $v; do mv "$f.orig" "$f"; done' EXIT
run() {
    CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-work/target} cargo +1.95.0 test --offline --locked \
        --manifest-path src/node115-staking/Cargo.toml --test signer_weights_115 >/dev/null 2>&1
}
fail=0
mutate() {
    for f in $s $r $v; do cp "$f.orig" "$f"; done
    sed -i "$3" "$2"
    if cmp -s "$2" "$2.orig"; then echo "$1: pattern not found"; fail=1; return; fi
    if run; then echo "$1: SURVIVED"; fail=1; else echo "$1: killed"; fi
}
mutate scale_1000_to_999 $s 's/stake.checked_mul(1000)/stake.checked_mul(999)/'
mutate protected_ge4_to_gt4 $s 's/&& protected.len() >= 4/\&\& protected.len() > 4/'
mutate self_delegation_ge_to_gt $s 's/stake.amount >= minimum/stake.amount > minimum/'
mutate owner_tie_reversed $r 's/Reverse(minimum), owner)/Reverse(minimum), Reverse(owner))/'
mutate keep_first_signer $v 's/        std::mem::swap(next, prev);/        let _ = (next, prev);/'
for f in $s $r $v; do cp "$f.orig" "$f"; done
run && echo "unmutated: pass" || { echo "unmutated: FAIL"; fail=1; }
exit $fail
