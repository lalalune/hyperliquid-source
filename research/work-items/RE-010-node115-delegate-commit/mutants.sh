#!/bin/bash
# RE-010 #3919: model mutants for src/node115-staking/tests/delegate_commit.rs; each must fail the test.
# Each edit is applied inside DelegationState::delegate_core only. Run from the repository root; restores
# delegation.rs after each mutant. Scratch output goes to work/delegate-commit.
set -u
D=src/node115-staking/src/delegation.rs
W=work/delegate-commit
mkdir -p "$W"
run() {
  name=$1; from=$2; to=$3
  cp "$D" "$W"/delegation.rs.orig
  python3 - "$D" "$from" "$to" <<'PY'
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
start = text.index("    fn delegate_core(")
end = text.index("    fn undelegate_core(", start)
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
git diff --quiet -- "$D" && echo "delegation.rs restored"
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test delegate_commit 2>&1 | grep 'test result'
