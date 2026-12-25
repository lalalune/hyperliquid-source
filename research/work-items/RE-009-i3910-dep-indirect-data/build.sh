#!/usr/bin/env bash
# Linux x86-64, from the repository root. No Cargo or network access.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
root=$PWD
vendor="$root/src/node115-db/vendor"
anyhow="$root/src/node115-base/vendor/anyhow-1.0.86"
abi="$root/research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs"
mkdir -p "$1"
d=$(cd "$1" && pwd)
rustc=$(rustup which --toolchain 1.95.0 rustc)
export RAYON_NUM_THREADS=1
"$rustc" -Vv
args=(--target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16
      --remap-path-prefix="$vendor=/home/ubuntu/hl/code_Mainnet/z_vendor")
lib=(--crate-type=rlib --cfg 'feature="std"' --cap-lints=allow)
(
    cd "$d"
    "$rustc" "${args[@]}" --crate-type=rlib --edition=2021 --crate-name jem_abi "$abi"
    "$rustc" "${args[@]}" "${lib[@]}" --edition=2015 --crate-name shlex \
        "$vendor/shlex-1.3.0/src/lib.rs"
    "$rustc" "${args[@]}" "${lib[@]}" --edition=2018 --cfg std_backtrace --crate-name anyhow \
        "$anyhow/src/lib.rs"
)
for mode in control selected; do
    mkdir "$d/$mode"
    (
        cd "$d/$mode"
        # Only the enum and its Display/Error implementations. The earlier
        # magic constants depend on primitives, which these items never use.
        sed -n -e '/^use core::fmt;$/p' -e '/^\/\/\/ EIP-7702 decode errors\./,$p' \
            "$vendor/revm-bytecode-41.0.0/src/eip7702.rs" >decode.rs
        extra=()
        if [[ "$mode" == selected ]]; then
            echo '#[global_allocator]' >probe.rs
            echo 'static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;' >>probe.rs
            extra=(--extern jem_abi=../libjem_abi.rlib)
        fi
        cat "$p/probe.rs" >>probe.rs
        "$rustc" "${args[@]}" --edition=2021 -Clto=thin -Csave-temps -Cllvm-args=-threads=1 -A dead_code \
            --extern shlex=../libshlex.rlib --extern anyhow=../libanyhow.rlib "${extra[@]}" probe.rs
    )
done
python3 -B "$p/capture.py" "$d" > "$d/compiler.json"
cmp "$p/compiler.json" "$d/compiler.json"
