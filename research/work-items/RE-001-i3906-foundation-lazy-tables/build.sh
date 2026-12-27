#!/bin/bash
set -euo pipefail
cargo +1.95.0 rustc --release --offline --locked --manifest-path "$(dirname "$0")/Cargo.toml" \
    --target-dir "${1:?supply a build directory}" --bin tables -- -Csave-temps -Adead_code
