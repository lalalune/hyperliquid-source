#!/usr/bin/env bash
# Each mutant changes one rule of select_owners / sweep_bucket in src/l1-shared/src/sweep_valuation.rs; the
# sweep_selection_115 test must fail for every one. Run from the repository root. Restores the file afterwards.
set -u
F=src/l1-shared/src/sweep_valuation.rs
mkdir -p work
cp "$F" work/sweep_selection.rs.orig
trap 'cp work/sweep_selection.rs.orig "$F"' EXIT
mutants=(
  's|    tail.copy_from_slice(&key\[12..\]);|    tail.copy_from_slice(\&key[..8]);|'
  's|    u64::from_le_bytes(tail) % SWEEP_BUCKETS|    u64::from_be_bytes(tail) % SWEEP_BUCKETS|'
  's|pub const SWEEP_BUCKETS: u64 = 40;|pub const SWEEP_BUCKETS: u64 = 41;|'
  's|(0..5).any(|(0..4).any(|'
  's#(0..5).any(|tag| value(key, tag) != 0)#(0..5).all(|tag| value(key, tag) != 0)#'
  's/ || listed(key) {/ || !listed(key) {/'
  's|        if sweep_bucket(key) != old_counter|        if sweep_bucket(key) == old_counter|'
)
caught=0
for m in "${mutants[@]}"; do
  cp work/sweep_selection.rs.orig "$F"
  sed -i "$m" "$F"
  if cmp -s "$F" work/sweep_selection.rs.orig; then echo "NOT APPLIED: $m"; continue; fi
  if (cd src/l1-shared && CARGO_TARGET_DIR=../../work/target-i3914 cargo +1.95.0 test --offline --locked -q --test sweep_selection_115 >/dev/null 2>&1); then
    echo "SURVIVED: $m"
  else
    echo "caught: $m"; caught=$((caught+1))
  fi
done
echo "caught $caught of ${#mutants[@]}"
