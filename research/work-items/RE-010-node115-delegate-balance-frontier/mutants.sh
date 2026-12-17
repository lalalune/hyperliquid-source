#!/bin/bash
# RE-010 #3919: model mutants for src/node115-staking/tests/delegate_balance_frontier.rs; each must fail the test.
# Run from the repository root; restores delegation.rs after each mutant. Scratch output goes to work/balance-frontier.
set -u
D=src/node115-staking/src/delegation.rs
W=work/balance-frontier
mkdir -p "$W"
run() {
  name=$1; from=$2; to=$3
  cp "$D" "$W"/delegation.rs.orig
  python3 - "$D" "$from" "$to" <<'PY'
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert text.count(old) == 1, old
open(path, "w").write(text.replace(old, new))
PY
  if cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test delegate_balance_frontier >"$W"/mutant.log 2>&1; then
    echo "mutant $name: SURVIVED"
  else
    echo "mutant $name: killed ($(grep -m1 -o 'panicked at [^:]*:[0-9]*' "$W"/mutant.log | sed 's/.*tests/tests/'); $(grep -m1 -E '^  (left|right)|assertion' "$W"/mutant.log | tr -s ' '))"
  fi
  cp "$W"/delegation.rs.orig "$D"
}
run strict_to_inclusive 'if available < amount {' 'if available <= amount {'
run wrapping_pending 'balance.saturating_sub(pending)' 'balance.wrapping_sub(pending)'
run ignore_pending 'balance.saturating_sub(pending)' 'balance.saturating_sub(pending * 0)'
git diff --quiet -- "$D" && echo "delegation.rs restored"
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test delegate_balance_frontier 2>&1 | grep 'test result'
