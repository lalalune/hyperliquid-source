#!/bin/bash
# SPDX-License-Identifier: MIT
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$packet/../../.." && pwd)
wave="$packet/../RE-012-node115-node-runtime-profiled-locks-wave34"
out=$(realpath "$1")
cp -r "$wave/harness" "$out/harness"
cd "$out/harness"
# Resolve just the existing vendored paths from the temporary copy.
sed -i "s|../../../../src/|$root/src/|g" Cargo.toml
sed -i "s|../../../../../src/|$root/src/|g" sampler/Cargo.toml
cp "$packet/owners.rs" src/
sed -i -e '/use crate::counted::Y;/d' \
    -e 's/let (r, g) = black_box(args)/let (_r, g) = black_box(args)/' \
    -e '/^\/\/\/ Opaque owned parts/,/^\/\/\/ Freeze status/{ /^\/\/\/ Freeze status/!d; }' \
    -e 's/hist: Hist(\[r.t; 9\]), extra: None/hist: Hist(Vec::new(), Vec::new(), Vec::new()), extra: None, freeze_changed: false/' src/freezes.rs
echo 'include!("owners.rs");' >>src/freezes.rs
cargo +1.95.0 rustc --offline --release --locked --target-dir "$out/target" -j4 -- \
    -Csave-temps -Csymbol-mangling-version=v0 -Clinker=true
