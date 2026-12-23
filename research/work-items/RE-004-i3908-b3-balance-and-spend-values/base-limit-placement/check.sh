#!/bin/bash
set -euo pipefail
packet=$(dirname "$0")
shared=research/work-items/RE-004-i3908-b9-price-band-and-average/side-band-placement
(cd "$packet/.." && sha256sum --quiet -c MANIFEST.sha256)
(cd "$shared" && sha256sum --quiet -c MANIFEST.sha256)
rustc +1.95.0 -Vv
for run in 1 2; do
    CARGO_TARGET_DIR="$PWD/work/i3908/pair$run" CARGO_BUILD_JOBS=4 RUSTFLAGS="-C save-temps" \
        cargo +1.95.0 build --release --target x86_64-unknown-linux-gnu --offline --locked \
        --manifest-path "$packet/../harness/Cargo.toml"
done
python3 -B "$packet/place.py"
