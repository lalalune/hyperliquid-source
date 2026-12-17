#!/usr/bin/env bash
set -euo pipefail
packet=research/work-items/RE-012-i3921-info-api-rebuild-account-links
build="${ACCOUNT_LINKS_BUILD_DIR:-$PWD/work/worker42/account-links-replay}"
export CARGO_BUILD_JOBS=2
export CARGO_TARGET_DIR="$build"
export RUSTFLAGS='-C save-temps'
for wave in 3 4; do
  cargo +1.95.0 build -j 2 --offline --locked --release \
    --target x86_64-unknown-linux-gnu \
    --manifest-path "research/work-items/RE-001-node115-first-party-serialize-wave${wave}-census/harness/Cargo.toml"
done
python3 -B "$packet/replay.py" --build-dir "$build" --output "$build/result"
for file in comparison.json linked.bin observations.txt; do
  cmp "$packet/$file" "$build/result/$file"
done
