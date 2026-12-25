#!/bin/bash
set -eu
p=$(dirname "$0")
bash "$p/../wake-first-match/run.sh"
for build in a b; do
  out=work/i3921/equal-$build
  opt=0
  if [ "$build" = b ]; then opt=3; fi
  rustc --edition=2021 -C overflow-checks=yes -C opt-level=$opt \
    src/node115-info-vault-summaries-select/l/examples/wake_clock.rs -o "$out/clock"
  python3 -B "$p/clock.py" "$out/rows" "$out/clock" > "$out/clock.log"
  cmp "$out/clock.log" "$p/offline.log"
done
