#!/bin/bash
# RE-002 #11391: one-flag pairs for an LLVM inline threshold on the RE-002-node115-deps-wave-requests probe
# (thin LTO, 16 codegen units, the inferred #115 profile). Variants:
#   base     no extra flag (equals the base of RE-002-i11391-profile-flag-pairs)
#   it<N>    RUSTFLAGS += -C llvm-args=-inline-threshold=<N>   (lane i11388 candidate, PR #12358: N=180)
# Each build goes into a fresh target dir $OUT/<variant>; an existing one is kept. Nothing is executed.
set -euo pipefail
root=$(git rev-parse --show-toplevel); p=$root/research/work-items/RE-002-node115-deps-wave-requests
out=${OUT:-$root/work/i11391-inline}
rustc +1.95.0 -V
for v in ${VARIANTS:-base it180 it225 it300}; do
    if [ -e "$out/$v" ]; then echo "kept existing $out/$v"; continue; fi
    extra=""
    case $v in
        base) ;;
        it*) extra="-C llvm-args=-inline-threshold=${v#it}" ;;
        *) echo "unknown variant $v"; exit 1 ;;
    esac
    env RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src $extra" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
        CARGO_PROFILE_RELEASE_LTO=thin CARGO_TARGET_DIR=$out/$v \
        cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml" 2>&1 | tail -2
    echo "built $v"
done
