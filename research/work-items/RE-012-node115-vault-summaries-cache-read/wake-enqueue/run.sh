#!/bin/bash
set -eu
d=$(dirname "$0")
mkdir -p work/i3921
for opt in 0 3; do
    out=work/i3921/wake-enqueue-$opt
    rustc --edition=2021 -C overflow-checks=yes -C opt-level=$opt \
        src/node115-info-vault-summaries-select/l/examples/wake_publish.rs -o "$out"
    python3 -B "$d/enqueue.py" "$out" > "$out.log"
    cmp "$out.log" "$d/offline.log"
done
