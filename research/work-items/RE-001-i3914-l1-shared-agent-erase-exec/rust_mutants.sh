#!/usr/bin/env bash
# Each mutant changes one rule of erase_decoded (tracker.rs) or the helpers it uses in lib.rs
# (remove_named, Moment::after_six_seconds) in src/node115-agent-erase-state; the erase_115 test
# must fail for every one. The first mutant edits only erase_decoded (the first of two matching lines). Run from the repository root. Restores both files afterwards.
set -u
D=src/node115-agent-erase-state
mkdir -p work
cp "$D/tracker.rs" work/erase_tracker.rs.orig
cp "$D/lib.rs" work/erase_lib.rs.orig
trap 'cp work/erase_tracker.rs.orig "$D/tracker.rs"; cp work/erase_lib.rs.orig "$D/lib.rs"' EXIT
mutants=(
  'tracker.rs|0,/    let rows = entry(\&mut tracker.user_to_extra_agents, owner);/s//    let Some(rows) = tracker.user_to_extra_agents.iter_mut().find(|r| r.0 == owner).map(|r| \&mut r.1) else { return 0x5c };/'
  'tracker.rs|s/        return 0x5c;/        return 0x1a2;/'
  'tracker.rs|s/BTreeSet::from(\[(displaced, words(now.after_six_seconds()))\])/BTreeSet::from([(displaced, words(now))])/'
  'tracker.rs|s/    \*entry(\&mut tracker.agents.linked.state.pending, owner) =$/    let _ = entry(\&mut tracker.agents.linked.state.pending, owner).insert((displaced, words(now.after_six_seconds())));\n    let _: BTreeSet<(Address, Words)> =/'
  'lib.rs|s/rows.iter().position(|row| key(row) == name)/rows.iter().rposition(|row| key(row) == name)/'
  'lib.rs|s/Some(rows.remove(index))/Some(rows.swap_remove(index))/'
  'lib.rs|s/let total = self.second + 6;/let total = self.second + 5;/'
)
caught=0
for entry in "${mutants[@]}"; do
  f=${entry%%|*}; m=${entry#*|}
  cp work/erase_tracker.rs.orig "$D/tracker.rs"; cp work/erase_lib.rs.orig "$D/lib.rs"
  sed -i "$m" "$D/$f"
  if cmp -s "$D/tracker.rs" work/erase_tracker.rs.orig && cmp -s "$D/lib.rs" work/erase_lib.rs.orig; then
    echo "NOT APPLIED: $entry"; continue
  fi
  if ! (cd "$D" && CARGO_TARGET_DIR=../../work/target cargo +1.95.0 build --offline --locked -q --features tracker --tests >/dev/null 2>&1); then
    echo "DOES NOT BUILD: $entry"; continue
  fi
  if (cd "$D" && CARGO_TARGET_DIR=../../work/target cargo +1.95.0 test --offline --locked -q --features tracker --test erase_115 >/dev/null 2>&1); then
    echo "SURVIVED: $entry"
  else
    echo "caught: $entry"; caught=$((caught+1))
  fi
done
echo "caught $caught of ${#mutants[@]}"
