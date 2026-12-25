#!/bin/bash
# SPDX-License-Identifier: MIT
# Run after the registration packet's build.sh and clock.sh.
set -eu
out=work/${1:?work directory}
clock=$out/clock
prev=research/work-items/RE-008-staking-delegate-ledger
# Compile the drop experiment with the shared registration row and Chrono.
sed '/^externs=()/a chrono=(../base/release/deps/libchrono-*.rlib); args+=(-Ldependency=../base/release/deps --extern chrono="$chrono")' \
    "$prev/full.sh" >"$clock/full.sh"
bash "$clock/full.sh" "$1/clock"
cd "$clock/full"
# Keep the reader and its error drop root in the same module. The
# registration path eagerly creates E149 even on a successful lookup.
sed 's/UserError::NoProfile/UserError::E149/' ../../registration.rs >registration.rs
sed -n '1p;6,13p' multi.rs | sed 's/fn error_drop/fn registration_error_drop/;s/fn io_drop/fn registration_io_drop/' >roots.rs
cat registration.rs roots.rs >addressed.rs
{ cat registration.rs; head -5 roots.rs; } >flat.rs
{ cat roots.rs; echo 'pub mod staking {'; cat registration.rs; echo '}'; } >nested.rs
args=(+1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Cllvm-args=-threads=3
      -Ccodegen-units=16 -Ldependency=../base/release/deps -Ldependency=deps/release/deps
      -Crelocation-model=pie --extern p=libp.rlib)
rustc "${args[@]}" --crate-type=lib --emit=obj --crate-name=selector ../../selector.rs
for mode in flat nested addressed; do
    rustc "${args[@]}" --crate-type=cdylib -Clto=thin -Clinker=true -Csave-temps \
        --crate-name=reader --out-dir "$mode" "$mode.rs"
done
ld -r -o all.o combined.o flat/reader.reader.*.o selector.*.o ../thin/clock.clock.*.o \
    ../thin/clock.chrono-*.o ../thin/clock.node115_base-*.o
