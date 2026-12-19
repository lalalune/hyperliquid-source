#!/bin/bash
# RE-010 #3919: model mutants for src/node115-staking/tests/delegate_commit.rs; each must fail the test.
# Each edit is applied inside one function of delegation.rs (DelegationState::delegate_core unless FN names
# another). Run from the repository root; restores delegation.rs after each mutant. The table controls edit one
# changed column of commit.tsv and must fail too. Scratch output goes to work/delegate-commit.
set -u
D=src/node115-staking/src/delegation.rs
W=work/delegate-commit
mkdir -p "$W"
run() {
  name=$1; from=$2; to=$3
  cp "$D" "$W"/delegation.rs.orig
  python3 - "$D" "$from" "$to" "${FN:-delegate_core}" <<'PY'
import sys
path, old, new, name = sys.argv[1:]
text = open(path).read()
start = text.index("    fn %s(" % name)
end = text.index("\n    }\n", start)
body = text[start:end]
assert body.count(old) == 1, old
open(path, "w").write(text[:start] + body.replace(old, new) + text[end:])
PY
  if cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test delegate_commit >"$W"/mutant.log 2>&1; then
    echo "mutant $name: SURVIVED"
  else
    echo "mutant $name: killed ($(grep -m1 -o 'panicked at [^:]*:[0-9]*' "$W"/mutant.log | sed 's/.*tests/tests/'); $(grep -m1 -E '^  (left|right)|assertion' "$W"/mutant.log | tr -s ' '))"
  fi
  cp "$W"/delegation.rs.orig "$D"
}
run total_refuses_overflow '*total = total.saturating_add(amount);' \
  '*total = total.checked_add(amount).ok_or(DelegationError::InsufficientBalanceToDelegate)?;'
run delegation_refuses_overflow 'entry.amount = entry.amount.saturating_add(amount);' \
  'entry.amount = entry.amount.checked_add(amount).ok_or(DelegationError::InsufficientBalanceToDelegate)?;'
run debit_from_available '*bal = bal.saturating_sub(amount);' '*bal = available.saturating_sub(amount);'
run no_lockup_relocks 'if !no_lockup {' 'if true {'
run epoch_minimum_not_rolled 'rec.epoch_min = rec.current;' 'rec.epoch_min = rec.epoch_min;'
run new_record_minimum 'epoch_min: 0,' 'epoch_min: amount,'
# Review finding on 0751a26fa8: writes the target never makes (no pending, profile, runtime or OTHER-row bytes
# in any changed column of commit.tsv).
run debit_clears_pending '*bal = bal.saturating_sub(amount);' \
  '*bal = bal.saturating_sub(amount); self.pending_withdrawals.remove(&user);'
run delegate_sets_disable_flag 'let total = self.validator_total_delegated.entry(validator).or_insert(0);' \
  'if let Some(info) = self.validators.get_mut(&validator) { info.delegations_disabled = true; } let total = self.validator_total_delegated.entry(validator).or_insert(0);'
run lockup_relocks_all_user_rows 'let total = self.validator_total_delegated.entry(validator).or_insert(0);' \
  'if !no_lockup { for row in user_map.values_mut() { row.locked_until = now.cooldown_deadline(lockup_secs, 0); } } let total = self.validator_total_delegated.entry(validator).or_insert(0);'
# The paths added after review: the landed lockup arithmetic (no date maximum, no leap-second carry), an absent
# outer row, and the active-stake overflow.
run lockup_without_date_maximum 'entry.locked_until = now.cooldown_deadline(lockup_secs, 0);' \
  'entry.locked_until = add_secs_saturating(now, lockup_secs);'
run new_row_lockup_without_date_maximum '                    now.cooldown_deadline(lockup_secs, 0)
                };' '                    add_secs_saturating(now, lockup_secs)
                };'
# Review finding on 9ed837692f: every existing row started from `old`, before `now`, so a lockup that stacks on an
# unexpired lock or never shortens one passed. existing_lock_unexpired (now + 43200 s) and
# existing_lock_past_lockup (now + 604800 s) both give now + 86400 s; existing_no_lockup_unexpired keeps its time.
run lockup_stacks_from_unexpired 'entry.locked_until = now.cooldown_deadline(lockup_secs, 0);' \
  'entry.locked_until = now.max(entry.locked_until).cooldown_deadline(lockup_secs, 0);'
run lockup_never_shortens 'entry.locked_until = now.cooldown_deadline(lockup_secs, 0);' \
  'entry.locked_until = entry.locked_until.max(now.cooldown_deadline(lockup_secs, 0));'
run no_lockup_releases_lock 'entry.locked_until = now.cooldown_deadline(lockup_secs, 0);' \
  'entry.locked_until = now.cooldown_deadline(lockup_secs, 0); } else { entry.locked_until = entry.locked_until.min(now);'
# Review finding on 514d848c37: without lockup the existing rows ran only to now + 43200 s, so capping the kept
# time at now + the lockup passed; existing_no_lockup_past_lockup keeps now + 604800 s.
run no_lockup_caps_at_lockup 'entry.locked_until = now.cooldown_deadline(lockup_secs, 0);' \
  'entry.locked_until = now.cooldown_deadline(lockup_secs, 0); } else { entry.locked_until = entry.locked_until.min(now.cooldown_deadline(lockup_secs, 0));'
run absent_user_row_refused 'let user_map = self.user_delegations.entry(user).or_default();' \
  'let Some(user_map) = self.user_delegations.get_mut(&user) else { return Err(DelegationError::InsufficientBalanceToDelegate) };'
run absent_total_starts_at_amount 'let total = self.validator_total_delegated.entry(validator).or_insert(0);' \
  'let total = self.validator_total_delegated.entry(validator).or_insert(amount);'
FN=add_active_stake run active_overflow_saturates \
  'None => self.add_overflow_alerts = self.add_overflow_alerts.saturating_add(1),' \
  'None => active.current_stake = u64::MAX,'
T=research/work-items/RE-010-node115-delegate-commit/commit.tsv
table() {
  name=$1; row=$2; from=$3; to=$4
  cp "$T" "$W"/commit.tsv.orig
  python3 - "$T" "$row" "$from" "$to" <<'PY'
import sys
path, row, old, new = sys.argv[1:]
lines = open(path).read().split("\n")
hits = [i for i, line in enumerate(lines) if line.startswith(row + "\t")]
assert len(hits) == 1, row
fields = lines[hits[0]].split("\t")
at = lines[0].split("\t").index("changed")
assert fields[at].count(old) == 1, old
fields[at] = fields[at].replace(old, new)
lines[hits[0]] = "\t".join(fields)
open(path, "w").write("\n".join(lines))
PY
  if cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test delegate_commit >"$W"/mutant.log 2>&1; then
    echo "table $name: SURVIVED"
  else
    echo "table $name: killed ($(grep -m1 -o 'panicked at [^:]*:[0-9]*' "$W"/mutant.log | sed 's/.*tests/tests/'); $(grep -m1 -E 'assertion|changed bytes' "$W"/mutant.log | tr -s ' '))"
  fi
  cp "$W"/commit.tsv.orig "$T"
}
# The changed column is read: a pending byte, an OTHER-row byte, a dropped locked-until span, a dropped outer
# row or an active byte on the overflow row each fail.
table names_pending pending_left 'balance+0x18..0x1a' 'balance+0x18..0x1a,pending+0x18..0x19'
table names_other_row existing_lockup 'dlg+0x18..0x1a' 'dlg+0x18..0x1a,dlg+0x48..0x49'
table drops_locked_until existing_lockup 'dlg+0x20..0x22,dlg+0x24..0x26,' ''
table drops_new_user_row no_user_row 'state+0x100..0x101,state+0x108..0x109,' ''
table names_active_on_overflow active_overflow 'balance+0x18..0x1a' 'active+0x20..0x21,balance+0x18..0x1a'
git diff --quiet -- "$D" "$T" && echo "delegation.rs and commit.tsv restored"
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test delegate_commit 2>&1 | grep 'test result'
