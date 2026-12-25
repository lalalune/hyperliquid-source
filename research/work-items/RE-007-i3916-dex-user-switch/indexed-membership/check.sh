#!/bin/bash
set -eu
c=src/node115-dex-registry-user-switch
mkdir -p work/i3920
rustc +1.95.0 -Vv
for i in 1 2; do
    rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes --crate-type lib --emit=obj "$c/tests/probe.rs" -o work/i3920/probe$i.o
done
cmp work/i3920/probe{1,2}.o
sha256sum work/i3920/probe{1,2}.o
CARGO_TARGET_DIR="$PWD/work/i3920/sw" CARGO_INCREMENTAL=0 RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps" cargo +1.95.0 test --release --offline --locked --manifest-path "$c/Cargo.toml" --test probe -- --test-threads=1
