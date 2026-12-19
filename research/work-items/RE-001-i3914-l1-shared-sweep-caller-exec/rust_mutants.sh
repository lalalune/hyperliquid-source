#!/usr/bin/env bash
# Each mutant changes one rule of advance_sweep (cleanup.rs) or of the nonce floor (nonce.rs) in
# src/node115-agent-erase-state; the sweep_caller_115 test must fail for every one. Run from the
# repository root. Restores both files afterwards.
set -u
D=src/node115-agent-erase-state
mkdir -p work
cp "$D/cleanup.rs" work/caller_cleanup.rs.orig
cp "$D/nonce.rs" work/caller_nonce.rs.orig
trap 'cp work/caller_cleanup.rs.orig "$D/cleanup.rs"; cp work/caller_nonce.rs.orig "$D/nonce.rs"' EXIT
mutants=(
  'cleanup.rs|s/        match seconds.checked_sub(10) {/        match seconds.checked_sub(11) {/'
  'cleanup.rs|s/            _ if day < 719_163 => 0,/            _ if day < 719_162 => 0,/'
  'cleanup.rs|s/            Some(shifted) => shifted \/ 3600,/            Some(shifted) => shifted \/ 3601,/'
  'cleanup.rs|s/            None => 23,/            None => 22,/'
  'cleanup.rs|s/    \*counter = old.saturating_add(1) % 40;/    *counter = old.wrapping_add(1) % 40;/'
  'cleanup.rs|s/    \*counter = old.saturating_add(1) % 40;/    *counter = old.saturating_add(1) % 41;/'
  'cleanup.rs|s/    Some(old)$/    Some(*counter)/'
  'nonce.rs|s/    let floor = timestamp_ms(exchange_clock).saturating_sub(172_800_000);/    let floor = timestamp_ms(exchange_clock).saturating_sub(172_799_999);/'
  'nonce.rs|s/    ms.max(0) as u64/    ms.unsigned_abs()/'
  'nonce.rs|s/i64::from(nanos \/ 1_000_000)/i64::from(nanos \/ 1_000_000_000)/'
)
caught=0
for entry in "${mutants[@]}"; do
  f=${entry%%|*}; m=${entry#*|}
  cp work/caller_cleanup.rs.orig "$D/cleanup.rs"
  cp work/caller_nonce.rs.orig "$D/nonce.rs"
  sed -i "$m" "$D/$f"
  if cmp -s "$D/$f" "work/caller_$f.orig"; then
    echo "NOT APPLIED: $f $m"; continue
  fi
  if ! (cd "$D" && CARGO_TARGET_DIR=../../work/target cargo +1.95.0 build --offline --locked -q --features tracker --tests >/dev/null 2>&1); then
    echo "DOES NOT BUILD: $f $m"; continue
  fi
  if (cd "$D" && CARGO_TARGET_DIR=../../work/target cargo +1.95.0 test --offline --locked -q --features tracker --test sweep_caller_115 >/dev/null 2>&1); then
    echo "SURVIVED: $f $m"
  else
    echo "caught: $f $m"; caught=$((caught+1))
  fi
done
echo "caught $caught of ${#mutants[@]}"
