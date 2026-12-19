#!/bin/sh
# Six mutants of the Rust TokenDelegate model (delegation.rs handle_token_delegate_at); each must
# fail tests/token_delegate_front_115.rs (a mutant that does not compile counts as a failure here).
# Run from the repository root. The model file is restored afterwards.
set -u
d=src/node115-staking/src/delegation.rs
cp "$d" "$d.orig"
log=${TMPDIR:-/tmp}/token_delegate_mutant.$$
trap 'mv "$d.orig" "$d"; rm -f "$log"' EXIT
run() {
    CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-work/target} cargo +1.95.0 test --offline --locked \
        --manifest-path src/node115-staking/Cargo.toml --test token_delegate_front_115 >"$log" 2>&1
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
mutate local_chain_no_panic 's/panic!("invalid chain");/let _ = 0;/'
mutate deadline_inclusive 's/if unlock_at < now {/if unlock_at <= now {/'
mutate protected_ignored 's/if self.permanent_self_delegation_validators.contains(&validator) {/if false {/'
mutate raw_above_1_checked 's/_ => DelegationMode::UncheckedUndelegate,/_ => DelegationMode::Undelegate { min_self_delegation: 0 },/'
mutate self_rule_skipped 's/let min_self = if user == validator {/let min_self = if false {/'
mutate year_shortened 's/cooldown_deadline(31_557_600, 0)/cooldown_deadline(31_557_599, 0)/'
cp "$d.orig" "$d"
run && echo "unmutated: pass" || { echo "unmutated: FAIL"; fail=1; }
exit $fail
