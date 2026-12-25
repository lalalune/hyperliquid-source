#!/bin/bash
# RE-002 #11391: extended one-flag-at-a-time pairs for the remaining top LLVM optimizer options
# from the live work-item census and untested rustc -C codegen flags, on the
# RE-002-node115-deps-wave-requests probe at the inferred #115 profile
# (opt-level 3, thin LTO, 16 codegen units, overflow checks on).
# Variants:
#   base         nothing added (inferred #115 profile)
#   cm-small     -C code-model=small                   (no-op default control)
#   iic5         -C llvm-args=-inline-instr-cost=5     (no-op default control)
#   iic7         -C llvm-args=-inline-instr-cost=7
#   sink-false   -C llvm-args=-simplifycfg-sink-common=false
#   fia          -C llvm-args=-force-import-all
#   rot4         -C llvm-args=-rotation-max-header-size=4
#   novec-loops  -C no-vectorize-loops
#   novec-slp    -C no-vectorize-slp
#   cm-medium    -C code-model=medium
#   mangle-v0    -C symbol-mangling-version=v0
# Each build goes into a fresh target dir $OUT/<variant>; an existing one is kept. Nothing is executed.
set -euo pipefail
root=$(git rev-parse --show-toplevel); p=$root/research/work-items/RE-002-node115-deps-wave-requests
out=${OUT:-$root/work/i11391-ext}
rustc +1.95.0 -V
for v in ${VARIANTS:-base cm-small iic5 iic7 sink-false fia rot4 novec-loops novec-slp cm-medium mangle-v0}; do
    if [ -e "$out/$v/release/requests" ]; then echo "kept existing $out/$v"; continue; fi
    case $v in
        base)        extra="" ;;
        cm-small)    extra="-C code-model=small" ;;
        iic5)        extra="-C llvm-args=-inline-instr-cost=5" ;;
        iic7)        extra="-C llvm-args=-inline-instr-cost=7" ;;
        sink-false)  extra="-C llvm-args=-simplifycfg-sink-common=false" ;;
        fia)         extra="-C llvm-args=-force-import-all" ;;
        rot4)        extra="-C llvm-args=-rotation-max-header-size=4" ;;
        novec-loops) extra="-C no-vectorize-loops" ;;
        novec-slp)   extra="-C no-vectorize-slp" ;;
        cm-medium)   extra="-C code-model=medium" ;;
        mangle-v0)   extra="-C symbol-mangling-version=v0" ;;
        *) echo "unknown variant $v"; exit 1 ;;
    esac
    env RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src $extra" \
        CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
        CARGO_PROFILE_RELEASE_LTO=thin \
        CARGO_TARGET_DIR=$out/$v \
        cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml" 2>&1 | tail -2
    echo "built $v"
done
