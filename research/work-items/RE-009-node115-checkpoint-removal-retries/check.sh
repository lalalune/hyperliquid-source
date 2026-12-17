#!/usr/bin/env bash
set -euo pipefail
z=research/work-items/RE-009-node115-checkpoint-removal-retries
out=$(mktemp -d "$PWD/work/retry.XXXXXXXX")
export TMPDIR="$out"
rustc +1.95.0 -V
for profile in 0 3; do
    rustc +1.95.0 --edition=2024 --test -C opt-level="$profile" "$z/paths.rs" -o "$out/test"
    "$out/test"
done
rustc +1.95.0 --edition=2024 -O "$z/paths.rs" -o "$out/paths"
(cd "$out" && ./paths fixture)
python3 -B "$z/verify_retry.py"
