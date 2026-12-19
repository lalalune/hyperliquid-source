#!/usr/bin/env bash
# Each mutant changes one rule of approve_named (tracker.rs) in src/node115-agent-erase-state;
# the named_115 test must fail for every one. Run from the repository root. Restores the file afterwards.
set -u
D=src/node115-agent-erase-state
mkdir -p work
cp "$D/tracker.rs" work/named_tracker.rs.orig
trap 'cp work/named_tracker.rs.orig "$D/tracker.rs"' EXIT
mutants=(
  's/    if !(1..=16).contains(\&name.len()) {/    if !(0..=16).contains(\&name.len()) {/'
  's/    if !(1..=16).contains(\&name.len()) {/    if !(1..=17).contains(\&name.len()) {/'
  's/        .any(|row| row.0 == key)$/        .any(|row| row.0 == key \&\& false)/'
  's/        schedule(tracker, owner, displaced.address, now);/        let _ = displaced;/'
  's/bonus.saturating_mul(2).saturating_add(3)/bonus.saturating_mul(2).saturating_add(2)/'
  's/bonus.saturating_mul(2).saturating_add(3)/bonus.wrapping_mul(2).saturating_add(3)/'
  's/        if rows.len() as u64 >= cap \&\& /        if rows.len() as u64 > cap \&\& /'
  's/ \&\& !UNLIMITED.contains(\&owner) {/ {/'
  's/    tracker.agents.linked.agent_to_user.push((key, owner));/    let _ = (key, owner);/'
)
caught=0
for m in "${mutants[@]}"; do
  cp work/named_tracker.rs.orig "$D/tracker.rs"
  sed -i "$m" "$D/tracker.rs"
  if cmp -s "$D/tracker.rs" work/named_tracker.rs.orig; then
    echo "NOT APPLIED: $m"; continue
  fi
  if ! (cd "$D" && CARGO_TARGET_DIR=../../work/target cargo +1.95.0 build --offline --locked -q --features tracker --tests >/dev/null 2>&1); then
    echo "DOES NOT BUILD: $m"; continue
  fi
  if (cd "$D" && CARGO_TARGET_DIR=../../work/target cargo +1.95.0 test --offline --locked -q --features tracker --test named_115 >/dev/null 2>&1); then
    echo "SURVIVED: $m"
  else
    echo "caught: $m"; caught=$((caught+1))
  fi
done
echo "caught $caught of ${#mutants[@]}"
