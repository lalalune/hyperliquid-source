#!/bin/bash
# Recompile the same probe with a local Arc<u64>, as in the range harness.
set -euo pipefail
p=research/work-items/RE-011-node115-i3922-step2-a
d=$1
python3 -B "$p/compose.py" "$d/control"
cd "$d/control"
sed -i 's/Arc<owned::Database>/Arc<u64>/' db/src/block_reader.rs
sed -i 's/owned::database()/Arc::new(0)/' evm_rpc/src/evm_store.rs
export TMPDIR=$PWD RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
cpu=$(python3 -c 'import os;print(min(os.sched_getaffinity(0)))')
taskset --cpu-list "$cpu" rustc +1.95.0 -O -Coverflow-checks=yes --edition=2021 --crate-name mybin -Ccodegen-units=16 --extern anyhow=../libanyhow.rlib --extern tokio=../libtokio.rlib -L dependency=.. -Clto=thin -Csave-temps -Clinker=/usr/bin/true --remap-path-prefix=evm_rpc/src/../../base=base --remap-path-prefix=evm_rpc/src/../../db=db evm_rpc/src/evm_store.rs
