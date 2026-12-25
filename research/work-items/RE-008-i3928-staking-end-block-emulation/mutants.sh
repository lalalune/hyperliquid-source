#!/usr/bin/env bash
# Each change of the reconstruction must fail the replay in hl-node. Run from the repository root.
set -u
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/work/end-block-target}" CARGO_INCREMENTAL=0
f=src/hl-node/src/staking_rewards.rs
g=src/node115-staking/src/end_block.rs
keep=$(mktemp -d)
cp $f "$keep/f"; cp $g "$keep/g"
trap 'cp "$keep/f" $f; cp "$keep/g" $g; rm -r "$keep"' EXIT
missed=0
mutant() {
    python3 - "$2" "$3" "$4" <<'P' || exit 1
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert text.count(old) == 1, (path, old)
open(path, "w").write(text.replace(old, new))
P
    out=$(cargo test -j4 --offline --locked --manifest-path src/hl-node/Cargo.toml --test staking_rewards 2>&1)
    if grep -q "test result: FAILED" <<<"$out"; then echo "$1: detected"; else echo "$1: MISSED"; missed=1; fi
    cp "$keep/f" $f; cp "$keep/g" $g
}
row='    epochs.end_block(validators, delegations);
'
mutant decay_before_row $f "$row    if decay {
        delegations.decay_stakes();
    }" "    if decay {
        delegations.decay_stakes();
    }
$row"
mutant row_before_rewards $f '    let decay = ledgers' '    let Ledgers { epochs, validators, delegations, .. } = &mut *ledgers;
    epochs.end_block(validators, delegations);
    let decay = ledgers'
mutant no_supply $f 'chain, now, max_supply, history' 'chain, now, max_supply: max_supply.and(None), history'
mutant no_pending_withdrawals $f 'pending.pending_wei)).collect()' '0 * pending.pending_wei)).collect()'
mutant stage_after_distribution $g '        let staged = if due.stage_reward { self.stage(block, stakes) } else { Staged::NotDue };
        let distributed = if due.distribute_staged_rewards {
            self.distribute(block, stakes, lockups)
        } else {
            Distributed::NotDue
        };' '        let distributed = if due.distribute_staged_rewards {
            self.distribute(block, stakes, lockups)
        } else {
            Distributed::NotDue
        };
        let staged = if due.stage_reward { self.stage(block, stakes) } else { Staged::NotDue };'
mutant lockups_forgotten $g '                lockups.insert(user, until);' '                let _ = until;'
exit $missed
