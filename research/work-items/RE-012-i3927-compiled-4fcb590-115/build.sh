#!/bin/bash
# Run inside an empty scratch directory, with absolute repository and packet paths.
set -eu
root=$1
packet=$2
items=$root/research/work-items
wave=$items/RE-012-node115-node-runtime-profiled-locks-wave34/harness/src
bash "$packet/deps.sh" "$root"
cp "$packet/collect.sh" .
chmod +x collect.sh
cp "$wave/freezes.rs" .
python3 -I -B - "$items" >layout.rs <<'PY'
import runpy, sys
print(runpy.run_path(sys.argv[1]+'/RE-012-i3927-freeze-return-115/verify.py')['layout_source']())
PY
cat >main.rs <<RS
#![allow(dead_code)]
#[path="$wave/lock.rs"] mod lock;
mod counted { use std::hint::black_box;
$(sed -n '74,77p' "$wave/counted.rs")
}
pub mod freezes;
mod layout;
fn main(){freezes::keep()}
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
RS
for model in baseline typed; do
    if test "$model" = typed; then
        patch -s freezes.rs < "$packet/writer.patch"
    fi
    # One implicit job, no spare tokens. Keep the original CGU partitioning.
    OUT="$model.o" python3 -I -B - <<'PY'
import os, subprocess
r, w = os.pipe()
os.environ['CARGO_MAKEFLAGS'] = f'-j --jobserver-auth={r},{w}'
subprocess.run("""rustup run 1.95.0 rustc --target x86_64-unknown-linux-gnu
    --crate-name profiled_locks --edition 2024 --crate-type bin -C lto=thin
    -C opt-level=3 -C codegen-units=16 -C symbol-mangling-version=v0
    -C overflow-checks=yes -L dependency=. --extern chrono=libchrono.rlib
    --extern sampler=libsampler.rlib --extern parking_lot=libparking_lot.rlib
    --extern tikv_jemallocator=libtikv_jemallocator.rlib
    -C linker=./collect.sh --emit=obj,link main.rs --out-dir .""".split(),
    pass_fds=(r, w), check=True)
PY
done
