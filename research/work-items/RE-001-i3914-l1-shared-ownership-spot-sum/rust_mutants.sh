#!/usr/bin/env bash
# Each mutant changes one rule of spot_total in src/l1-shared/src/sweep_valuation.rs; the spot_total_115 vector
# test must fail for every one. Run from the repository root. Restores the source file afterwards.
set -u
F=src/l1-shared/src/sweep_valuation.rs
cp "$F" work/spot_total.rs.orig
trap 'cp work/spot_total.rs.orig "$F"' EXIT
mutants=(
  's|            amount / 100$|            amount / 10|'
  's|            if priced.rate == 0 {|            if priced.rate == 0 \&\& false {|'
  's|                if token == 1 {|                if token == 2 {|'
  's|                } else if token >= rows {|                } else if token > rows {|'
  's|                } else if exempt(token) {|                } else if !exempt(token) {|'
  's|                    value.min(TOKEN_VALUE_CAP)|                    value|'
  's|let value = priced.value.unwrap_or(0);|let value = priced.value.unwrap_or(1);|'
)
caught=0
for m in "${mutants[@]}"; do
  cp work/spot_total.rs.orig "$F"
  sed -i "$m" "$F"
  if cmp -s "$F" work/spot_total.rs.orig; then echo "NOT APPLIED: $m"; continue; fi
  if (cd src/l1-shared && CARGO_TARGET_DIR=../../work/target-i3914 cargo +1.95.0 test --offline --locked -q --test spot_total_115 >/dev/null 2>&1); then
    echo "SURVIVED: $m"
  else
    echo "caught: $m"; caught=$((caught+1))
  fi
done
echo "caught $caught of ${#mutants[@]}"
