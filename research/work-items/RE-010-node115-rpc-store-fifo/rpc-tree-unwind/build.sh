#!/bin/bash
set -eu
d=work/i3922/tx/target/release/deps
mkdir -p work/i3922/timeout-tree
rustc --edition=2021 -O -Ccodegen-units=2 --cfg 'feature="timeout-tree"' -Coverflow-checks=yes -Clto=thin -Csave-temps --crate-name cleanup --crate-type=cdylib --out-dir work/i3922/timeout-tree -L dependency=$d --extern tikv_jemallocator=$(echo $d/libtikv_jemallocator-*.rlib) research/work-items/RE-008-node115-consensus-writer-depth/cleanup.rs
