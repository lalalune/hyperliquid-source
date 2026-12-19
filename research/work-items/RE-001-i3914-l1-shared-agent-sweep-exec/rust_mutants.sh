#!/usr/bin/env bash
# Each mutant changes one rule of sweep_agents (tracker.rs) or prune_nonces (nonce.rs) in
# src/node115-agent-erase-state; the sweep_115 test must fail for every one. Run from the repository root.
# Restores both files afterwards.
set -u
D=src/node115-agent-erase-state
mkdir -p work
cp "$D/tracker.rs" work/sweep_tracker.rs.orig
cp "$D/nonce.rs" work/sweep_nonce.rs.orig
trap 'cp work/sweep_tracker.rs.orig "$D/tracker.rs"; cp work/sweep_nonce.rs.orig "$D/nonce.rs"' EXIT
mutants=(
  'tracker.rs|s/agent.valid_until.is_none_or(|end| end >= cutoff)/agent.valid_until.is_none_or(|end| end > cutoff)/'
  'tracker.rs|s/        if owners.contains(owner) \&\& /        if (owners.contains(owner) || true) \&\& /'
  'tracker.rs|s/        !rows.is_empty()$/        true/'
  'tracker.rs|s/\.filter(|(key, owner)| !owners.contains(owner) || removed.contains(key))/.filter(|(_, owner)| !owners.contains(owner))/'
  'tracker.rs|s/    let deadline = words(now.after_six_seconds());/    let deadline = words(now);/'
  'nonce.rs|s/take_while(|\&\&n| n < floor)/take_while(|\&\&n| n <= floor)/'
  'nonce.rs|s/        !row.values.is_empty()/        true/'
)
caught=0
for entry in "${mutants[@]}"; do
  f=${entry%%|*}; m=${entry#*|}
  cp work/sweep_tracker.rs.orig "$D/tracker.rs"; cp work/sweep_nonce.rs.orig "$D/nonce.rs"
  sed -i "$m" "$D/$f"
  if cmp -s "$D/tracker.rs" work/sweep_tracker.rs.orig && cmp -s "$D/nonce.rs" work/sweep_nonce.rs.orig; then
    echo "NOT APPLIED: $entry"; continue
  fi
  if ! (cd "$D" && CARGO_TARGET_DIR=../../work/target cargo +1.95.0 build --offline --locked -q --features tracker --tests >/dev/null 2>&1); then
    echo "DOES NOT BUILD: $entry"; continue
  fi
  if (cd "$D" && CARGO_TARGET_DIR=../../work/target cargo +1.95.0 test --offline --locked -q --features tracker --test sweep_115 >/dev/null 2>&1); then
    echo "SURVIVED: $entry"
  else
    echo "caught: $entry"; caught=$((caught+1))
  fi
done
echo "caught $caught of ${#mutants[@]}"
