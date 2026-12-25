#!/bin/bash
set -eu
d=$(dirname "$0")
h=research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census/harness/hb16
out=$1
mkdir -p "$out/h"/{bin_hb16,lib_hb16}/src
cp "$h"/Cargo.{toml,lock} "$out/h/"
for c in bin_hb16 lib_hb16; do cp "$h/$c/Cargo.toml" "$out/h/$c/"; done
cp "$d/lib.rs" "$out/h/lib_hb16/src/"
cp "$d/main.rs" "$out/h/bin_hb16/src/"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$out/h/Cargo.toml" --target-dir "$out/target" -j 3 -p hl_w21_ihb_bin_hb16
