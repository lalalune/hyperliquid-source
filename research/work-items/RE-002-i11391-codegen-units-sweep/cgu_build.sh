#!/bin/bash
# Offline thin-LTO builds of the RE-002-node115-deps-wave-requests probe,
# changing only the Cargo release-profile codegen-units setting.
# Each build goes into a fresh target dir $OUT/<units>; an existing one is refused.
set -euo pipefail
root=$(git rev-parse --show-toplevel); p=$root/research/work-items/RE-002-node115-deps-wave-requests
out=${OUT:-$root/work/i11391-cgu}
rustc +1.95.0 -V
for n in ${UNITS:-1 2 4 8 16 32 64 256}; do
    if [ -e "$out/$n" ]; then echo "refusing to reuse existing $out/$n"; exit 1; fi
    RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$n \
        CARGO_PROFILE_RELEASE_LTO=thin CARGO_TARGET_DIR=$out/$n \
        cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml" 2>&1 | tail -2
    echo "built $n"
done
