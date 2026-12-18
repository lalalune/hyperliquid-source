#!/usr/bin/env bash
# Offline compile of existing licensed/independently authored harness. No captured execution.
set -euo pipefail
cd "$(dirname "$0")/../../.."
packet=research/work-items/RE-012-i3921-info-api-rebuild-coin-helper
for pass in a b; do
    build="$PWD/work/worker42-coin-clean-$pass"
    if [ -e "$build" ]; then
        echo "Build directory already exists: $build; use a fresh checkout or retain it for inspection." >&2
        exit 1
    fi
    mkdir -p work
    CARGO_BUILD_JOBS=2 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=24 \
      CARGO_TARGET_DIR="$build" RUSTFLAGS='-C save-temps' \
      cargo +1.95.0 build --offline --locked --release \
        --target x86_64-unknown-linux-gnu \
        --manifest-path research/work-items/RE-010-alt-action-serializers/harness/Cargo.toml \
        --bin shared > "work/worker42-coin-clean-$pass.log" 2>&1
    python3 "$packet/replay.py" --objects "$build/x86_64-unknown-linux-gnu/release/deps"
    cp work/worker42-coin-replay/comparison.json "work/worker42-coin-clean-$pass.json"
done
cmp work/worker42-coin-clean-a.json work/worker42-coin-clean-b.json
