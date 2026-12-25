#!/usr/bin/env bash
set -euo pipefail
# Keep rustc's ordinary link as an independent, complete negative control.
# Re-lower both driver units using only stock LLVM passes, never a function
# selection or any mutation of IR, assembly, object code or the node image.
cc "$@"
export PATH="$SYSROOT/lib/rustlib/x86_64-unknown-linux-gnu/bin:$PATH"
export LD_LIBRARY_PATH="$SYSROOT/lib:${LD_LIBRARY_PATH:-}"
args=()
count=0
for arg; do
    case "$arg" in
        *.tagged_arm_rmp.*.rcgu.o)
            bc=${arg%.o}.thin-lto-after-pm.bc
            test -f "$bc"
            copy=$POST_DIR/$(basename "$arg")
            printf "%s\n" "$(basename "$bc")" >> "$POST_DIR/units"
            opt -passes='function(dse,simplifycfg<sink-common-insts>,instcombine)' "$bc" -o - |
                llc -O3 -relocation-model=pic -filetype=obj -function-sections \
                    -data-sections -x86-relax-relocations=false -o "$copy"
            count=$((count+1))
            arg=$copy
            ;;
        */tagged_arm_rmp) arg=$POST_DIR/tagged_arm_rmp ;;
    esac
    args+=("$arg")
done
[[ $count = 2 ]]
cc "${args[@]}"
