#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
(cd "$q/.." && sha256sum --quiet -c MANIFEST.sha256)
rustc +1.95.0 -Vv
python3 "$q/prepare.py"
for run in 1 2; do
    CARGO_TARGET_DIR="$PWD/work/i3908/pair$run" CARGO_BUILD_JOBS=4 RUSTFLAGS="-C save-temps" \
        cargo +1.95.0 build --release --target x86_64-unknown-linux-gnu --offline --locked \
        --manifest-path work/i3908/reference/harness/Cargo.toml
done
python3 -B "$q/verify_chain.py"
w=work/i3908/reference/harness
cat "$q/cases.rs" >> "$w/l1/src/lib.rs"
CARGO_TARGET_DIR="$PWD/work/i3908/ref-tests" cargo +1.95.0 test --offline --locked \
    --manifest-path "$w/l1/Cargo.toml" --lib reference_chain
