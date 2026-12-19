#!/bin/sh
# The ring packet's eight mutants of the Rust reward-delegation model (rewards.rs delegate_rewards
# and the delegation.rs code it reaches), run against the B-tree table alone
# (tests/reward_delegation_body_115.rs, reward_delegation_body_btree_maps_match_target_vectors).
# Run from the repository root. Both model files are restored afterwards.
set -u
r=src/node115-staking/src/rewards.rs
d=src/node115-staking/src/delegation.rs
cp "$r" "$r.orig"
cp "$d" "$d.orig"
trap 'mv "$r.orig" "$r"; mv "$d.orig" "$d"; rm -f "$log"' EXIT
log=${TMPDIR:-/tmp}/reward_delegation_mutant.$$
run() {
    CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-work/target} cargo +1.95.0 test --offline --locked \
        --manifest-path src/node115-staking/Cargo.toml --test reward_delegation_body_115 -- --exact reward_delegation_body_btree_maps_match_target_vectors >"$log" 2>&1
}
fail=0
mutate() {
    cp "$r.orig" "$r"
    cp "$d.orig" "$d"
    sed -i "$3" "$2"
    if cmp -s "$2" "$2.orig"; then echo "$1: pattern not found"; fail=1; return; fi
    if run; then echo "$1: SURVIVED"; fail=1
    elif grep -q "test result: FAILED" "$log"; then echo "$1: killed"
    else echo "$1: did not compile"; fail=1; fi
}
mutate key_ignores_flag "$r" 's/totals.entry((row.user, row.flag))/totals.entry((row.user, false))/'
mutate key_sum_wraps "$r" 's/\*total = total.saturating_add(row.amount);/*total = total.wrapping_add(row.amount);/'
mutate key_total_overwritten "$r" 's/\*total = total.saturating_add(row.amount);/*total = row.amount;/'
mutate lockup_requested "$r" 's/crate::DelegationMode::Delegate { no_lockup: true }/crate::DelegationMode::Delegate { no_lockup: false }/'
mutate profile_not_bypassed "$d" 's/if (!no_lockup \&\& info.profile_disabled) || info.delegations_disabled/if info.profile_disabled || info.delegations_disabled/'
mutate debit_skipped "$d" 's/\*bal = bal.saturating_sub(amount);/let _ = (\&bal, amount);/'
mutate active_overflow_saturates "$d" 's/None => self.add_overflow_alerts = self.add_overflow_alerts.saturating_add(1),/None => active.current_stake = u64::MAX,/'
mutate no_lockup_relocks "$d" 's/if !no_lockup {/if true {/'
cp "$r.orig" "$r"
cp "$d.orig" "$d"
run && echo "unmutated: pass" || { echo "unmutated: FAIL"; fail=1; }
exit $fail
