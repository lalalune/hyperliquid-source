#!/bin/bash
set -eu
cd "$1"
export TMPDIR="$PWD" RUSTUP_AUTO_INSTALL=0
cpu=$(python3 -c 'import os;print(min(os.sched_getaffinity(0)))')
taskset --cpu-list "$cpu" rustc +1.95.0 --edition=2021 --test -Ccodegen-units=1 -Coverflow-checks=yes -Clink-arg=-Wl,--threads=1 \
    --extern owned=libowned.rlib --extern anyhow=libanyhow.rlib --extern tokio=libtokio.rlib \
    -L dependency=. evm_rpc/src/test.rs -o range-tests
taskset --cpu-list "$cpu" ./range-tests --test-threads=1
sed 's/[[:space:]]*$//' trace.tsv
