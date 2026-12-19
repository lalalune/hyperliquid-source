#!/bin/bash
# RE-002 #11391: one LLVM knob given to ONE non-final crate of the requests probe through RUSTC_WRAPPER
# (knob_wrapper.sh), the remaining per-crate path that knob_build.sh does not cover. Same profile as
# knob_build.sh (opt-level 3, thin LTO, 16 codegen units). Variant w<crate>.<knob><value>, e.g.
# wserde.it225 = -C llvm-args=-inline-threshold=225 for --crate-name serde only.
# Fresh target dir $OUT/<variant> per variant; an existing one is kept. Nothing is executed.
set -euo pipefail
root=$(git rev-parse --show-toplevel); p=$root/research/work-items/RE-002-node115-deps-wave-requests
here=$root/research/work-items/RE-002-i11391-llvm-knob-pairs
out=${OUT:-$root/work/i11391-knob}
rustc +1.95.0 -V
for v in ${VARIANTS:-wserde.it225 wserde.it100 wserde.iil70 wserde_core.it225 wserde_json.it225 wdeps_requests.it225 wchrono.it225}; do
    if [ -e "$out/$v" ]; then echo "kept existing $out/$v"; continue; fi
    crate=${v%%.*}; crate=${crate#w}; k=${v#*.}
    case $k in
        it[0-9]*) extra="-C llvm-args=-inline-threshold=${k#it}" ;;
        iil*) extra="-C llvm-args=-import-instr-limit=${k#iil}" ;;
        *) echo "unknown variant $v"; exit 1 ;;
    esac
    env RUSTC_WRAPPER="$here/knob_wrapper.sh" KNOB_CRATE="$crate" KNOB_FLAGS="$extra" \
        RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
        CARGO_PROFILE_RELEASE_LTO=thin CARGO_TARGET_DIR=$out/$v \
        cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml" 2>&1 | tail -2
    echo "built $v"
done
