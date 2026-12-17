#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
rustc +1.95.0 -Vv
python3 -B "$q/../verify.py"
python3 -B "$q/../../RE-009-node115-checkpoint-removal-retries/verify_retry.py"
python3 -B "$q/verify.py"
for mode in debug release; do
    echo "$mode"
    args=()
    if [[ $mode == release ]]; then args+=(--release); fi
    cargo +1.95.0 test --quiet --offline --locked --manifest-path src/node115-db/Cargo.toml "${args[@]}" --test checkpoint_home --test checkpoint_tail --test checkpoint_maintenance -- --test-threads=1 | sed -E '/^$/d;s/finished in [0-9.]+s/finished/'
done
