#!/usr/bin/env bash
# RE-005 #3912. build.sh OUT [LIMIT]: the unchanged probe of RE-002-node115-deps-wave-deployments with an import limit.
set -euo pipefail
out=${1:?new target directory under work}
limit=${2:-300}
test ! -e "$out"
RUSTFLAGS="-C save-temps -Cllvm-args=-import-instr-limit=$limit" CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
    CARGO_TARGET_DIR=$out cargo +1.95.0 build --release --offline --locked -j 4 \
    --manifest-path research/work-items/RE-002-node115-deps-wave-deployments/Cargo.toml
