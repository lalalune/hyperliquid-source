#!/bin/bash
# Use the same locked dependencies and ThinLTO settings as the consensus probe.
set -euo pipefail
out=$(realpath "${1:?empty scratch directory}")
packet=$(realpath "$(dirname "$0")")
prev=research/work-items/RE-001-node115-consensus-error-fields
mkdir "$out/input"
cp "$prev/diag.rs" "$out/input/"
cat "$packet/latency.rs" >> "$out/input/diag.rs"
sed -i '/^pub fn retain() {/a\    black_box(line as *const ());' "$out/input/diag.rs"
sed '/^# Disrupt/,$d' "$prev/build.sh" > "$out/input/build.sh"
cat >> "$out/input/build.sh" <<'SH'
sed -i '/bucket_n/s/Option<u64>/Option<i64>/' node/src/diag.rs
compile negative
SH
bash "$out/input/build.sh" "$out"
