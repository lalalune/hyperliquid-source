#!/bin/bash
set -eu
p=$(dirname "$0")
mkdir -p work/i3921
for opt in 0 3; do
  out=work/i3921/wake-release-$opt
  rustc --edition=2021 -C overflow-checks=yes -C opt-level=$opt \
    src/node115-info-vault-summaries-select/l/examples/wake_release.rs -o "$out"
  python3 -B "$p/check.py" "$out" > "$out.log"
  cmp "$out.log" "$p/offline.log"
done
