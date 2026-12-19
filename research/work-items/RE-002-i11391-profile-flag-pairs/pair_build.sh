#!/bin/bash
# Offline thin-LTO builds of the RE-002-node115-deps-wave-requests probe at 16 codegen units
# (the inferred #115 profile), changing one Cargo release-profile setting per variant:
#   base               the inferred profile (debug-assertions off, panic unwind)
#   debug-assertions   CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true
#   panic-abort        CARGO_PROFILE_RELEASE_PANIC=abort
# Each build goes into a fresh target dir $OUT/<variant>; an existing one is refused.
# Nothing is executed.
set -euo pipefail
root=$(git rev-parse --show-toplevel); p=$root/research/work-items/RE-002-node115-deps-wave-requests
out=${OUT:-$root/work/i11391-pairs}
rustc +1.95.0 -V
for v in ${VARIANTS:-base debug-assertions panic-abort}; do
    if [ -e "$out/$v" ]; then echo "refusing to reuse existing $out/$v"; exit 1; fi
    extra=()
    case $v in
        base) ;;
        debug-assertions) extra=(CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true) ;;
        panic-abort) extra=(CARGO_PROFILE_RELEASE_PANIC=abort) ;;
        *) echo "unknown variant $v"; exit 1 ;;
    esac
    env "${extra[@]}" RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
        CARGO_PROFILE_RELEASE_LTO=thin CARGO_TARGET_DIR=$out/$v \
        cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml" 2>&1 | tail -2
    echo "built $v"
done
