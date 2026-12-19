#!/bin/sh
# Ten mutants of the Rust undelegate model (delegation.rs undelegate_core, sub_active_stake,
# maybe_disable_after_self_undelegate, delegate_or_undelegate_at); each must fail
# tests/undelegate_body_115.rs (a mutant that does not compile counts as a failure of this script).
# Run from the repository root. The model file is restored afterwards.
set -u
d=src/node115-staking/src/delegation.rs
cp "$d" "$d.orig"
log=${TMPDIR:-/tmp}/undelegate_mutant.$$
trap 'mv "$d.orig" "$d"; rm -f "$log"' EXIT
run() {
    CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-work/target} cargo +1.95.0 test --offline --locked \
        --manifest-path src/node115-staking/Cargo.toml --test undelegate_body_115 >"$log" 2>&1
}
fail=0
mutate() {
    cp "$d.orig" "$d"
    sed -i "$2" "$d"
    if cmp -s "$d" "$d.orig"; then echo "$1: pattern not found"; fail=1; return; fi
    if run; then echo "$1: SURVIVED"; fail=1
    elif grep -q "test result: FAILED" "$log"; then echo "$1: killed"
    else echo "$1: did not compile"; fail=1; fi
}
mutate lockup_inclusive 's/if entry.locked_until > now {/if entry.locked_until >= now {/'
mutate min_self_inclusive 's/if remaining < min_self {/if remaining <= min_self {/'
mutate record_epoch_inverted 's/if rec.last_epoch == current_epoch {/if rec.last_epoch != current_epoch {/'
mutate record_min_overwritten 's/rec.epoch_min = rec.epoch_min.min(rec.current);/rec.epoch_min = rec.current;/'
mutate active_min_kept 's/active.epoch_min_stake = active.epoch_min_stake.min(active.current_stake);/let _ = active.epoch_min_stake;/'
mutate disable_threshold_inclusive 's/d.amount < self.min_self_delegation_for_delegations/d.amount <= self.min_self_delegation_for_delegations/'
mutate disable_any_user 's/if user != validator {/if false {/'
mutate zero_row_kept 's/if remaining == 0 {/if false {/'
mutate credit_overwrites 's/\*bal = bal.saturating_add(credited);/*bal = credited;/'
mutate unchecked_checks_lockup 's/self.undelegate_core(now, current_epoch, user, validator, amount, None)?;/self.undelegate_core(now, current_epoch, user, validator, amount, Some(0))?;/'
cp "$d.orig" "$d"
run && echo "unmutated: pass" || { echo "unmutated: FAIL"; fail=1; }
exit $fail
