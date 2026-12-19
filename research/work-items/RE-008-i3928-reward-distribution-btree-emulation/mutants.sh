#!/bin/sh
# The ring packet's ten mutants of the Rust distribution model, run against the B-tree table alone
# (tests/distribute_body_115.rs, distribution_body_btree_maps_match_target_vectors).
# Run from the repository root. The model file is restored afterwards.
set -u
v=src/node115-staking/src/rewards.rs
cp "$v" "$v.orig"
trap 'mv "$v.orig" "$v"' EXIT
run() {
    CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-work/target} cargo +1.95.0 test --offline --locked \
        --manifest-path src/node115-staking/Cargo.toml --test distribute_body_115 -- --exact distribution_body_btree_maps_match_target_vectors >/dev/null 2>&1
}
fail=0
mutate() {
    cp "$v.orig" "$v"
    sed -i "$2" "$v"
    if cmp -s "$v" "$v.orig"; then echo "$1: pattern not found"; fail=1; return; fi
    if run; then echo "$1: SURVIVED"; fail=1; else echo "$1: killed"; fi
}
mutate epoch_selection_inverted 's/if stake.last_epoch == epoch {/if stake.last_epoch != epoch {/'
mutate commission_ceiling_lt 's/if fraction <= REWARD_FRACTION_CEILING {/if fraction < REWARD_FRACTION_CEILING {/'
mutate commission_credit_raw 's/entry.amount = noted_add(notes, entry.amount, amount - pool);/entry.amount = noted_add(notes, entry.amount, raw);/'
mutate payout_credit_uncapped 's/entry.amount = noted_add(notes, entry.amount, left - next);/entry.amount = noted_add(notes, entry.amount, payout);/'
mutate lockup_boundary_le 's/Some(until) if now < until => {/Some(until) if now <= until => {/'
mutate bonus_full_payout 's/let bonus = payout >> 1;/let bonus = payout;/'
mutate row_without_bonus 's/row_amount = noted_add(notes, bonus, payout);/row_amount = payout;/'
mutate expired_lockup_kept 's/Some(_) => entry.long_term_lockup_until = None,/Some(_) => {}/'
mutate remainder_not_returned 's/returned = noted_add(notes, returned, left);/let _ = left;/'
mutate no_history_keeps_staged 's/            self.staged_rewards.clear();/            let _ = 0;/'
cp "$v.orig" "$v"
run && echo "unmutated: pass" || { echo "unmutated: FAIL"; fail=1; }
exit $fail
