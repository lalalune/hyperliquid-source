#!/usr/bin/env bash
# Usage, from the repository root: build.sh OUT. Builds the harness of RE-001-node115-foundation-l1-map-serde-visitors
# with 16 codegen units into OUT (outside research/, about 1 GB). rustc/cargo 1.95.0, offline. Nothing is linked or run.
set -euo pipefail
R=$PWD; mkdir -p "$1"; O=$(cd "$1" && pwd)
cp -R "$R/research/work-items/RE-001-node115-foundation-l1-map-serde-visitors/harness" "$O/harness"
find "$O/harness" -name Cargo.toml -print0 | xargs -0 sed -i.bak -E "s@\"(\.\./){4,5}(src|research)/@\"$R/\2/@g"
rustc +1.95.0 -V
(cd "$O/harness" && CARGO_INCREMENTAL=0 RUSTFLAGS="-Csave-temps -Clinker=$(command -v true) -Ccodegen-units=16" cargo +1.95.0 build \
    --release --offline --locked -j4 --target x86_64-unknown-linux-gnu --target-dir "$O/out" 2>&1 | grep Finished)
python3 -B "$R/research/work-items/RE-002-i11364-unwind-vaults-47fd9b0/verify.py" --objects "$O/out/x86_64-unknown-linux-gnu/release/deps"
