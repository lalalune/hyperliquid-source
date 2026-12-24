#!/usr/bin/env bash
# Build the vote-split candidate and compare it with node 115 0x36740c0. Usage: build.sh OUT (empty dir).
# DEPS=dir reuses the cargo builds of an earlier RE-001-node115-median-rate-bucket-run build.sh OUT. MIT.
set -eu
p=research/work-items/RE-001-node115-median-rate-bucket-run
q=research/work-items/RE-001-node115-p06-vote-split
out=$1
dir=$out/t/a/b/probe
mkdir -p "$dir"
ln -sfn "$PWD/src" "$out/t/src"
cp "$p/guardenv.rs" "$p/driver.rs" "$dir/"
python3 "$q/splice.py" "$p/probe.rs" "${SPLIT:-$q/split.rs}" "$dir/probe.rs"
PROBE_ROOT="$dir" bash "$p/build.sh" "$out/build" > "$out/build.log" 2>&1
python3 "$q/compare.py" "$out/build/obj"
