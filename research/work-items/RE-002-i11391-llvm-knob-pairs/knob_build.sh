#!/bin/bash
# RE-002 #11391: one-knob pairs for the LLVM inliner / ThinLTO-import options that node #115 harness
# packets set (census in knob-census.json), on the RE-002-node115-deps-wave-requests probe at the
# inferred #115 profile (opt-level 3, thin LTO, 16 codegen units, overflow checks on).
# Each variant adds exactly one `-C llvm-args=-<knob>=<value>` to RUSTFLAGS for every crate:
#   base      nothing added (same recipe as RE-002-i11391-profile-flag-pairs base)
#   it<N>     -inline-threshold=N            (LLVM O3 threshold is 250 when unset)
#   iil<N>    -import-instr-limit=N          (ThinLTO import limit, default 100)
#   icc<N>    -inline-cold-callsite-threshold=N (default 45)
#   ihint<N>  -inlinehint-threshold=N        (default 325)
#   icold<N>  -inlinecold-threshold=N        (default 45)
#   bin-<v>   the same knob given only to the final `requests` crate (`cargo rustc --bin requests -- ...`):
#             the stable-Cargo way to pass a flag to one crate; with thin LTO that process also runs the
#             ThinLTO backend over every crate's modules, while the dependencies' pre-link stage keeps the default
#   x-<opt>   -C llvm-args=-<opt> verbatim, for the next most frequent options of the census:
#             inline-instr-cost=7 (default 5), simplifycfg-sink-common=false (default true),
#             force-import-all, rotation-max-header-size=4 (default 16), inline-call-penalty=25 (default 25)
# iil100, icold45 and x-inline-call-penalty=25 restate the defaults and are no-op controls.
# Each build goes into a fresh target dir $OUT/<variant>; an existing one is kept. Nothing is executed.
set -euo pipefail
root=$(git rev-parse --show-toplevel); p=$root/research/work-items/RE-002-node115-deps-wave-requests
out=${OUT:-$root/work/i11391-knob}
rustc +1.95.0 -V
for v in ${VARIANTS:-base iil100 icold45 it250 it225 it100 it300 iil70 iil50 iil200 icc60 icc90 ihint480 ihint205 icold120 bin-it180 bin-it225 bin-iil70 x-inline-instr-cost=7 x-simplifycfg-sink-common=false x-force-import-all x-rotation-max-header-size=4 x-inline-call-penalty=25}; do
    if [ -e "$out/$v" ]; then echo "kept existing $out/$v"; continue; fi
    cmd=(build); k=$v
    case $v in bin-*) cmd=(rustc --bin requests); k=${v#bin-} ;; esac
    case $k in
        base) extra="" ;;
        it[0-9]*) extra="-C llvm-args=-inline-threshold=${k#it}" ;;
        iil*) extra="-C llvm-args=-import-instr-limit=${k#iil}" ;;
        icc*) extra="-C llvm-args=-inline-cold-callsite-threshold=${k#icc}" ;;
        ihint*) extra="-C llvm-args=-inlinehint-threshold=${k#ihint}" ;;
        icold*) extra="-C llvm-args=-inlinecold-threshold=${k#icold}" ;;
        x-*) extra="-C llvm-args=-${k#x-}" ;;
        *) echo "unknown variant $v"; exit 1 ;;
    esac
    if [ "${cmd[0]}" = build ]; then flags="$extra"; post=(); else flags=""; post=(-- $extra); fi
    env RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src $flags" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
        CARGO_PROFILE_RELEASE_LTO=thin CARGO_TARGET_DIR=$out/$v \
        cargo +1.95.0 "${cmd[@]}" --release --offline --locked --manifest-path "$p/Cargo.toml" "${post[@]}" 2>&1 | tail -2
    echo "built $v"
done
