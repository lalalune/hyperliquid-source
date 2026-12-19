#!/usr/bin/env bash
# Each mutant changes one rule of approve_primary (tracker.rs) in src/node115-agent-erase-state;
# the approve_115 test must fail for every one. Run from the repository root. Restores the file afterwards.
set -u
D=src/node115-agent-erase-state
mkdir -p work
cp "$D/tracker.rs" work/approve_tracker.rs.orig
trap 'cp work/approve_tracker.rs.orig "$D/tracker.rs"' EXIT
mutants=(
  's/        current.map(|i| primary.swap_remove(i).1)/        current.map(|i| primary.remove(i).1)/'
  's/        current.map(|i| primary.swap_remove(i).1)/        { if let Some(i) = current { primary.swap_remove(i); } None }/'
  's/        if \*user != owner || primary\[i\].1.address != key {/        if primary[i].1.address != key {/'
  's/        if \*user != owner || primary\[i\].1.address != key {/        if *user != owner {/'
  's/        primary\[i\].1 = next;/        let _ = next;/'
  's/        reverse.push((key, owner));/        let _ = reverse;/'
  's/            Some(i) => Some(core::mem::replace(\&mut primary\[i\].1, next)),/            Some(i) => { primary[i].1 = next; None }/'
)
caught=0
for m in "${mutants[@]}"; do
  cp work/approve_tracker.rs.orig "$D/tracker.rs"
  sed -i "$m" "$D/tracker.rs"
  if cmp -s "$D/tracker.rs" work/approve_tracker.rs.orig; then
    echo "NOT APPLIED: $m"; continue
  fi
  if ! (cd "$D" && CARGO_TARGET_DIR=../../work/target cargo +1.95.0 build --offline --locked -q --features tracker --tests >/dev/null 2>&1); then
    echo "DOES NOT BUILD: $m"; continue
  fi
  if (cd "$D" && CARGO_TARGET_DIR=../../work/target cargo +1.95.0 test --offline --locked -q --features tracker --test approve_115 >/dev/null 2>&1); then
    echo "SURVIVED: $m"
  else
    echo "caught: $m"; caught=$((caught+1))
  fi
done
echo "caught $caught of ${#mutants[@]}"
