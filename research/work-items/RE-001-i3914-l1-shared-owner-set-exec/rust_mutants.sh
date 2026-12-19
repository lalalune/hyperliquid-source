#!/usr/bin/env bash
# Each mutant changes one rule of owner_set / owner_key_hash in src/l1-shared/src/sweep_valuation.rs; the
# owner_set_115 test must fail for every one. Run from the repository root. Restores the file afterwards.
set -u
F=src/l1-shared/src/sweep_valuation.rs
mkdir -p work
cp "$F" work/owner_set.rs.orig
trap 'cp work/owner_set.rs.orig "$F"' EXIT
mutants=(
  's#    kept.retain(|key| seen.insert(\*key));#    kept.reverse(); kept.retain(|key| seen.insert(*key)); kept.reverse();#'
  's#    kept.retain(|key| seen.insert(\*key));#    kept.retain(|key| seen.insert(*key) || true);#'
  's/ | 20 << 56;/ | 24 << 56;/'
  's/ | 20 << 56;/;/'
  's|    v\[2\] ^= 0xff;|    v[2] ^= 0xee;|'
  's|    for _ in 0..3 {|    for _ in 0..4 {|'
  's|        v\[0\] ^= m;|        round(\&mut v);\n        v[0] ^= m;|'
  's|    for m in \[le8(0), le8(8), tail\] {|    for m in [le8(8), le8(0), tail] {|'
  's|        k0 ^ 0x6c79_6765_6e65_7261,|        k1 ^ 0x6c79_6765_6e65_7261,|'
)
caught=0
for m in "${mutants[@]}"; do
  cp work/owner_set.rs.orig "$F"
  sed -i "$m" "$F"
  if cmp -s "$F" work/owner_set.rs.orig; then echo "NOT APPLIED: $m"; continue; fi
  if ! (cd src/l1-shared && CARGO_TARGET_DIR=../../work/target cargo +1.95.0 build --offline --locked -q --tests >/dev/null 2>&1); then
    echo "DOES NOT BUILD: $m"; continue
  fi
  if (cd src/l1-shared && CARGO_TARGET_DIR=../../work/target cargo +1.95.0 test --offline --locked -q --test owner_set_115 >/dev/null 2>&1); then
    echo "SURVIVED: $m"
  else
    echo "caught: $m"; caught=$((caught+1))
  fi
done
echo "caught $caught of ${#mutants[@]}"
