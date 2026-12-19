#!/usr/bin/env bash
# Each mutant changes one rule of consume_pending in src/node115-agent-erase-state/cleanup.rs; the
# expiry_115 test must fail for every one. Run from the repository root. Restores the file afterwards.
set -u
F=src/node115-agent-erase-state/cleanup.rs
mkdir -p work
cp "$F" work/expiry_cleanup.rs.orig
trap 'cp work/expiry_cleanup.rs.orig "$F"' EXIT
mutants=(
  's/            if at > cutoff {/            if at >= cutoff {/'
  's/            linked.agent_to_user.swap_remove(i);/            linked.agent_to_user.remove(i);/'
  's/                rows.swap_remove(i);/                rows.remove(i);/'
  's/        if !preserve_nonces.contains(&key) {/        if true {/'
  's/        !entries.is_empty()/        true/'
  's/    for key in due {/    for key in due.into_iter().rev() {/'
)
caught=0
for m in "${mutants[@]}"; do
  cp work/expiry_cleanup.rs.orig "$F"
  sed -i "$m" "$F"
  if cmp -s "$F" work/expiry_cleanup.rs.orig; then echo "NOT APPLIED: $m"; continue; fi
  if ! (cd src/node115-agent-erase-state && CARGO_TARGET_DIR=../../work/target cargo +1.95.0 build --offline --locked -q --features tracker --tests >/dev/null 2>&1); then
    echo "DOES NOT BUILD: $m"; continue
  fi
  if (cd src/node115-agent-erase-state && CARGO_TARGET_DIR=../../work/target cargo +1.95.0 test --offline --locked -q --features tracker --test expiry_115 >/dev/null 2>&1); then
    echo "SURVIVED: $m"
  else
    echo "caught: $m"; caught=$((caught+1))
  fi
done
echo "caught $caught of ${#mutants[@]}"
