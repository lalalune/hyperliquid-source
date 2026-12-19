#!/usr/bin/env bash
# Each mutant changes one rule of reassess_due (src/node115-agent-erase-state/cleanup.rs); the
# reassess_gate_115 test must fail for every one. Run from the repository root. Restores the file.
set -u
D=src/node115-agent-erase-state
mkdir -p work
cp "$D/cleanup.rs" work/gate_cleanup.rs.orig
trap 'cp work/gate_cleanup.rs.orig "$D/cleanup.rs"' EXIT
mutants=(
  's/    if chain == 2 {/    if chain >= 2 {/'
  's/    if chain == 2 {/    if chain == 3 {/'
  's/        previous_second \/ 60 != second \/ 60/        previous_second \/ 3600 != second \/ 3600/'
  's/        previous_second \/ 60 != second \/ 60/        previous_second \/ 60 < second \/ 60/'
  's/        previous_second \/ 60 != second \/ 60/        previous_day * 1440 + (previous_second \/ 60) as i32 != day * 1440 + (second \/ 60) as i32/'
  's/        previous_day < day$/        previous_day <= day/'
  's/        previous_day < day$/        (previous_day, previous_second) < (day, second)/'
  's/        previous_day < day$/        (previous_day as u32) < (day as u32)/'
)
caught=0
for m in "${mutants[@]}"; do
  cp work/gate_cleanup.rs.orig "$D/cleanup.rs"
  sed -i "$m" "$D/cleanup.rs"
  if cmp -s "$D/cleanup.rs" work/gate_cleanup.rs.orig; then
    echo "NOT APPLIED: $m"; continue
  fi
  if ! (cd "$D" && CARGO_TARGET_DIR=../../work/target cargo +1.95.0 build --offline --locked -q --features tracker --tests >/dev/null 2>&1); then
    echo "DOES NOT BUILD: $m"; continue
  fi
  if (cd "$D" && CARGO_TARGET_DIR=../../work/target cargo +1.95.0 test --offline --locked -q --features tracker --test reassess_gate_115 >/dev/null 2>&1); then
    echo "SURVIVED: $m"
  else
    echo "caught: $m"; caught=$((caught+1))
  fi
done
echo "caught $caught of ${#mutants[@]}"
