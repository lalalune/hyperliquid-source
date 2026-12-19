#!/usr/bin/env bash
# Each mutant changes one rule of src/l1-shared/src/sweep_valuation.rs; the target-vector test must fail for every one.
# Run from the repository root. Restores the source file afterwards.
set -u
F=src/l1-shared/src/sweep_valuation.rs
cp "$F" work/sweep_valuation.rs.orig
trap 'cp work/sweep_valuation.rs.orig "$F"' EXIT
mutants=(
  's/if product.is_finite() { product as i64 } else { 0 }/product as i64/'
  's/if whole == i64::MIN {/if whole == i64::MIN \&\& false {/'
  's/whole.clamp(-SCALED_LIMIT, SCALED_LIMIT)/whole/'
  's/total.saturating_add(part)/total.wrapping_add(part)/'
  's/if (helper as i64) < 0 {/if helper == u64::MAX {/'
  's/let part = if value > UNSCALED_ABOVE {/let part = if value >= u64::MAX {/'
  's/scale(value as i64, rate)?.max(0) as u64/scale(value as i64, rate)? as u64/'
  's/if (total as i64) < 0 {/if total == u64::MAX {/'
)
caught=0
for m in "${mutants[@]}"; do
  cp work/sweep_valuation.rs.orig "$F"
  sed -i "$m" "$F"
  if cmp -s "$F" work/sweep_valuation.rs.orig; then echo "NOT APPLIED: $m"; continue; fi
  if (cd src/l1-shared && CARGO_TARGET_DIR=../../work/target-i3914 cargo +1.95.0 test --offline --locked -q --test sweep_valuation_115 >/dev/null 2>&1); then
    echo "SURVIVED: $m"
  else
    echo "caught: $m"; caught=$((caught+1))
  fi
done
echo "caught $caught of ${#mutants[@]}"
