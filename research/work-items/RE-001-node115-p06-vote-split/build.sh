#!/usr/bin/env bash
# Build split (0x36740c0) and split10 (0x3673b80) in the median-rate probe and compare both with node 115.
# Usage: build.sh OUT (empty dir). DEPS=dir reuses the cargo builds of an earlier
# RE-001-node115-median-rate-bucket-run build.sh OUT. CONTROL=name builds a control (see splice.py);
# NOUP=1 leaves out the upstream push of up_push.rs. MIT.
set -eu
p=research/work-items/RE-001-node115-median-rate-bucket-run
q=research/work-items/RE-001-node115-p06-vote-split
out=$1
dir=$out/t/a/b/probe
mkdir -p "$dir"
ln -sfn "$PWD/src" "$out/t/src"
cp "$p/guardenv.rs" "$p/driver.rs" "$dir/"
if [ -z "${NOUP:-}" ]; then cat "$q/up_push.rs" >> "$dir/guardenv.rs"; fi
python3 "$q/splice.py" "$p/probe.rs" "$q/split.rs" "$dir/probe.rs" "${CONTROL:-}"
PROBE_ROOT="$dir" bash "$p/build.sh" "$out/build" > "$out/build.log" 2>&1
python3 "$q/compare.py" "$out/build/obj" ${WRITE:+--write}
