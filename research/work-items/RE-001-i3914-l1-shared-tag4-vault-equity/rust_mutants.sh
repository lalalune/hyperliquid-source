#!/usr/bin/env bash
# Each mutant changes one rule on the composed tag-4 path: tag4 in src/l1-shared/src/sweep_valuation.rs or the
# follower projection in src/vaults/src/followers.rs. The sweep_tag4_vaults_115 vector test must fail for every
# one. Run from the repository root. Restores both source files afterwards.
set -u
A=src/l1-shared/src/sweep_valuation.rs
B=src/vaults/src/followers.rs
mkdir -p work
cp "$A" work/tag4_a.rs.orig
cp "$B" work/tag4_b.rs.orig
trap 'cp work/tag4_a.rs.orig "$A"; cp work/tag4_b.rs.orig "$B"' EXIT
mutants=(
  "$A|s|        let part = if value > UNSCALED_ABOVE {|        let part = if value >= 0 {|"
  "$A|s|            scale(value as i64, rate)?.max(0) as u64|            scale(value as i64, rate)?.max(1) as u64|"
  "$A|s|    if (total as i64) < 0 {|    if (total as i64) < -1 {|"
  "$B|s|    let projected = finite_clamp_i64(follower.share \* (equity as f64)).max(0);|    let projected = finite_clamp_i64(follower.share * (equity as f64));|"
  "$B|s|        return (0, 0);|        return (1, 0);|"
  "$B|s|    let projected = finite_clamp_i64(follower.share \* (equity as f64))|    let projected = finite_clamp_i64(follower.share + (equity as f64))|"
)
caught=0
for m in "${mutants[@]}"; do
  f=${m%%|*}; expr=${m#*|}
  cp work/tag4_a.rs.orig "$A"; cp work/tag4_b.rs.orig "$B"
  sed -i "$expr" "$f"
  if cmp -s "$A" work/tag4_a.rs.orig && cmp -s "$B" work/tag4_b.rs.orig; then echo "NOT APPLIED: $m"; continue; fi
  if (cd src/l1-shared && CARGO_TARGET_DIR=../../work/target-i3914 cargo +1.95.0 test --offline --locked -q --test sweep_tag4_vaults_115 >/dev/null 2>&1); then
    echo "SURVIVED: $m"
  else
    echo "caught: $m"; caught=$((caught+1))
  fi
done
echo "caught $caught of ${#mutants[@]}"
