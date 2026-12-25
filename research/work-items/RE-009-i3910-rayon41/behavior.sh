#!/usr/bin/env bash
# Run only the independent test driver on pristine locked dependencies.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
mkdir "$1"
d=$(cd "$1" && pwd)
python3 -B "$p/stage.py" "$d" copy
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
export TMPDIR="$d" CARGO_TARGET_DIR="$d/target" CARGO_HOME="$d/cargo"
cd "$d/research/work-items/RE-002-node115-rayon-user-rows/harness"
cp "$p/behavior.rs" src/main.rs
cp "$p/slots.tsv" src/
cargo +1.95.0 --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' \
    build --offline --locked -j1 -p rayon_user_rows
for width in 1 2 8 32; do
    "$d/target/debug/rayon_user_rows" "$width"
done
