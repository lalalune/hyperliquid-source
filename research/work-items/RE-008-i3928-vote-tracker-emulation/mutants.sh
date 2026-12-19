#!/bin/sh
# Five mutants of the Rust jail-vote model must fail tests/vote_tracker_115.rs.
# Run from the repository root. The model file is restored afterwards.
set -u
f=src/node115-staking/src/jailing.rs
cp "$f" "$f.orig"
trap 'mv "$f.orig" "$f"' EXIT
run() {
    CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-work/target} cargo +1.95.0 test --offline --locked \
        --manifest-path src/node115-staking/Cargo.toml --test vote_tracker_115 >/dev/null 2>&1
}
fail=0
mutate() {
    cp "$f.orig" "$f"
    sed -i "$2" "$f"
    if cmp -s "$f" "$f.orig"; then echo "$1: pattern not found"; fail=1; return; fi
    if run; then echo "$1: SURVIVED"; fail=1; else echo "$1: killed"; fi
}
mutate quorum_gt_to_ge 's/3 \* u128::from(s) > 2 \* u128::from(t)/3 * u128::from(s) >= 2 * u128::from(t)/'
mutate limit_gt_to_ge 's/count() > 0x897/count() >= 0x897/'
mutate drop_had_quorum 's/if had_quorum || !quorum(weights, votes)/if !quorum(weights, votes)/'
mutate drop_voter_known 's/if !weights.contains_key(&signer) {/if false {/'
mutate saturating_total 's/let total = weights.values().copied().try_fold(0u64, u64::checked_add);/let total = Some(weights.values().copied().fold(0u64, u64::saturating_add));/'
cp "$f.orig" "$f"
run && echo "unmutated: pass" || { echo "unmutated: FAIL"; fail=1; }
exit $fail
