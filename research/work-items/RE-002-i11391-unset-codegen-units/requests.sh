#!/bin/bash
# The probe of RE-002-node115-deps-wave-requests with codegen-units = 16 and with the setting
# left out; everything else as in RE-002-i11391-codegen-units-sweep/cgu_build.sh.
# usage: requests.sh OUT   then: python3 requests.py OUT
set -euo pipefail
root=$(git rev-parse --show-toplevel); p=$root/research/work-items/RE-002-node115-deps-wave-requests
mkdir -p "$1"; out=$(cd "$1" && pwd); export CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_LTO=thin
unset CARGO_PROFILE_RELEASE_CODEGEN_UNITS
for n in 16 unset; do
    if [ -e "$out/$n" ]; then echo "refusing to reuse $out/$n"; exit 1; fi
    vars=(); [ $n = unset ] || vars=("CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$n")
    env "${vars[@]}" CARGO_TARGET_DIR="$out/$n" RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" \
        cargo +1.95.0 build -j "${JOBS:-4}" --release --offline --locked --manifest-path "$p/Cargo.toml" 2>&1 | tail -1
done
