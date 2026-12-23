#!/bin/bash
set -euo pipefail
p=research/work-items/RE-011-node115-i3922-step2-a
d=$1
cat "$d/evm_rpc/src/evm_store.rs" "$p/tests.rs" > "$d/evm_rpc/src/test.rs"
cd "$d"
export TMPDIR=$d RUSTUP_AUTO_INSTALL=0
rustc +1.95.0 --edition=2021 --test -Ccodegen-units=1 -Coverflow-checks=yes --extern owned=libowned.rlib --extern anyhow=libanyhow.rlib --extern tokio=libtokio.rlib -L dependency=. evm_rpc/src/test.rs -o point-tests
./point-tests --test-threads=1
