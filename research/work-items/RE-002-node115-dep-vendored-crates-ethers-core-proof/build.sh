#!/bin/bash
set -eu
p=$(dirname "$0")
d=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1
t=x86_64-unknown-linux-gnu
w=work/eth-target
cargo +1.95.0 build -j2 --offline --locked --manifest-path "$d/Cargo.toml" --target-dir "$w" -p ethers-core --release --target "$t"
lib="$w/$t/release/deps"
rlib=("$lib"/libethers_core-*.rlib)
test "${#rlib[@]}" = 1
rustc +1.95.0 --edition=2021 --target "$t" -Copt-level=3 -Coverflow-checks=yes -Clto=thin --extern "ethers_core=${rlib[0]}" -L "dependency=$lib" -L "dependency=$w/release/deps" "$p/driver.rs" -o "$w/driver"
