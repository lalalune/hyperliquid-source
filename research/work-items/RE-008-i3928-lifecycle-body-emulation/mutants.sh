#!/bin/sh
# Eight mutants of the Rust lifecycle model must fail tests/lifecycle_body_115.rs.
# Run from the repository root. The model file is restored afterwards.
set -u
v=src/node115-staking/src/validator_lifecycle.rs
cp "$v" "$v.orig"
trap 'mv "$v.orig" "$v"' EXIT
run() {
    CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-work/target} cargo +1.95.0 test --offline --locked \
        --manifest-path src/node115-staking/Cargo.toml --test lifecycle_body_115 >/dev/null 2>&1
}
fail=0
mutate() {
    cp "$v.orig" "$v"
    sed -i "$2" "$v"
    if cmp -s "$v" "$v.orig"; then echo "$1: pattern not found"; fail=1; return; fi
    if run; then echo "$1: SURVIVED"; fail=1; else echo "$1: killed"; fi
}
mutate local_deadline_gt_to_ge 's/if val_unlock > now {/if val_unlock >= now {/'
mutate name_guard_100_to_101 's/(&patch.name, 100)/(\&patch.name, 101)/'
mutate empty_history_round_1 's/history.latest_round().unwrap_or(0)/history.latest_round().unwrap_or(1)/'
mutate ip_jail_ignores_skip 's/if patch.node_ip.is_some() \&\& !skip_jail {/if patch.node_ip.is_some() {/'
mutate unregister_total_gt_1 's/if entry.total_delegated != 0 {/if entry.total_delegated > 1 {/'
mutate signer_always_changed 's/let signer_changed = old_signer != new_profile.signer;/let signer_changed = true;/'
mutate register_clock_now 's/last_signer_or_ip_change: JailingTime::new(719_163, 0, 0),/last_signer_or_ip_change: now,/'
mutate global_clock_not_stored 's/            self.last_global_signer_or_ip_change = now;/            let _ = now;/'
cp "$v.orig" "$v"
run && echo "unmutated: pass" || { echo "unmutated: FAIL"; fail=1; }
exit $fail
