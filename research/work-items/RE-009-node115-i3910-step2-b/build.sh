#!/bin/bash
set -eu
p=research/work-items/RE-009-node115-i3910-step2-b
d=$1
[[ $d == "$PWD"/work/i3910-step2-b/* && -d $d && ! -e $d/evm_rpc ]]
variant=${2:-normal}
[[ $variant == normal || $variant == single || $variant == last ]]
export TMPDIR="$d" RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
python3 -B "$p/compose.py" "$d" "$variant"
cpu=$(python3 -c 'import os;print(min(os.sched_getaffinity(0)))')
r=(taskset --cpu-list "$cpu" rustc +1.95.0 -O -Coverflow-checks=yes)
if [[ $variant == normal ]]; then
    lib=("${r[@]}" -Ccodegen-units=1 --crate-type rlib --cap-lints allow --out-dir "$d")
    "${lib[@]}" --edition=2018 --crate-name pin_project_lite src/net-utils/vendor/pin-project-lite-0.2.19/src/lib.rs
    "${lib[@]}" --edition=2018 --crate-name anyhow --cfg std_backtrace --cfg 'feature="std"' src/node115-base/vendor/anyhow-1.0.86/src/lib.rs
    "${lib[@]}" --edition=2021 --crate-name tokio --cfg 'feature="rt"' --extern "pin_project_lite=$d/libpin_project_lite.rlib" src/net-utils/vendor/tokio-1.53.1/src/lib.rs
    "${lib[@]}" --edition=2021 research/work-items/RE-011-node115-i3922-step2-a/owned.rs
else
    cp "$3"/*.rlib "$d/"
fi
cd "$d"
libs=(--extern owned=libowned.rlib --extern anyhow=libanyhow.rlib --extern tokio=libtokio.rlib -L dependency=.)
"${r[@]}" --edition=2021 --crate-name mybin -Ccodegen-units=16 "${libs[@]}" -Clto=thin -Csave-temps -Clinker=/usr/bin/true \
    '-Cllvm-args=-tail-dup-size=3 -tail-merge-size=2' \
    --remap-path-prefix=evm_rpc/src/../../base=base --remap-path-prefix=evm_rpc/src/../../db=db evm_rpc/src/evm_store.rs
# Preserve the post-LTO consumer objects. Discard only this build's temporary IR.
python3 -B -c 'from pathlib import Path
for path in Path.cwd().glob("mybin.*.bc"):
    path.unlink()'
