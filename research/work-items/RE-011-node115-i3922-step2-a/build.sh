#!/bin/bash
set -euo pipefail
p=research/work-items/RE-011-node115-i3922-step2-a
d=$1
export TMPDIR=$d RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
python3 -B "$p/compose.py" "$d"
cpu=$(python3 -c 'import os;print(min(os.sched_getaffinity(0)))')
r=(taskset --cpu-list "$cpu" rustc +1.95.0 -O -Coverflow-checks=yes)
lib=("${r[@]}" -Ccodegen-units=1 --crate-type rlib --cap-lints allow --out-dir "$d")
"${lib[@]}" --edition=2018 --crate-name pin_project_lite src/net-utils/vendor/pin-project-lite-0.2.19/src/lib.rs
"${lib[@]}" --edition=2018 --crate-name anyhow --cfg std_backtrace --cfg 'feature="std"' src/node115-base/vendor/anyhow-1.0.86/src/lib.rs
"${lib[@]}" --edition=2021 --crate-name tokio --cfg 'feature="rt"' --extern "pin_project_lite=$d/libpin_project_lite.rlib" src/net-utils/vendor/tokio-1.53.1/src/lib.rs
"${lib[@]}" --edition=2021 "$p/owned.rs"
cd "$d"
rust=("${r[@]}" --edition=2021 --crate-name mybin)
object=(-Clto=thin -Csave-temps -Clinker=/usr/bin/true)
libs=(--extern owned=libowned.rlib --extern anyhow=libanyhow.rlib --extern tokio=libtokio.rlib -L dependency=.)
"${rust[@]}" -Ccodegen-units=16 "${libs[@]}" "${object[@]}" --remap-path-prefix=evm_rpc/src/../../base=base --remap-path-prefix=evm_rpc/src/../../db=db evm_rpc/src/evm_store.rs
(cd solo && "${rust[@]}" -Ccodegen-units=1 "${object[@]}" evm_rpc/src/evm_store.rs)
