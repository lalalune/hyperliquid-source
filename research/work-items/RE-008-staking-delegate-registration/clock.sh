#!/bin/bash
# SPDX-License-Identifier: MIT
# Additional build after build.sh, using the base crate's real Chrono dependency.
set -eu
d=work/${1:?build directory}/clock
mkdir "$d"
RUSTFLAGS="--remap-path-prefix=vendor/chrono-0.4.38=/home/ubuntu/hl/code_Mainnet/z_vendor/chrono" \
CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true \
    cargo +1.95.0 build --release --offline --locked -j4 --target-dir "$d/base" \
    --manifest-path src/node115-base/Cargo.toml >"$d/cargo.log" 2>&1
deps=$PWD/$d/base/release/deps
chrono=("$deps"/libchrono-*.rlib)
base=("$deps"/libnode115_base-*.rlib)
sed '/^pub mod time {/,/^}/c\pub mod time { pub use chrono::NaiveDateTime as Moment; }' "$d/../ledger.rs" >"$d/ledger.rs"
sed -e 's/fn deadline(registered: Time/fn deadline(registered: \&Time/' \
    -e 's/deadline(registered, /deadline(\&registered, /' "$d/../caller.rs" >"$d/caller.rs"
{
    echo 'use node115_base::cadence::duration_from_seconds; use chrono::{NaiveDateTime,TimeDelta};'
    echo '#[unsafe(no_mangle)]'
    sed -n '/^pub fn deadline(/,/^}/p' src/node115-base/src/bucket_guard/observer.rs
} >"$d/clock.rs"
cd "$d"
args=(+1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Cllvm-args=-threads=2
      -Ldependency="$deps" --extern chrono="$chrono")
rustc "${args[@]}" --crate-type=rlib --crate-name=p -Ccodegen-units=16 --emit=link,llvm-ir ledger.rs
rustc "${args[@]}" --crate-type=cdylib --crate-name=clock -Cllvm-args=-inline-threshold=205 \
    --extern node115_base="$base" -Clto=thin -Csave-temps -Clinker=true -Ccodegen-units=16 \
    clock.rs --out-dir thin
args+=(--crate-type=lib -Crelocation-model=pie --extern p=libp.rlib --emit=obj,llvm-ir)
rustc "${args[@]}" --crate-name=reg -Ccodegen-units=16 ../registration.rs
rustc "${args[@]}" --crate-name=selector -Ccodegen-units=16 ../selector.rs
rustc "${args[@]}" --crate-name=token_low -Cllvm-args=-disable-branch-fold caller.rs
ld -r -u change_delegation -o linked.o libp.rlib reg.*.o token_low.o selector.*.o \
    thin/clock.clock.*.o thin/clock.chrono-*.o thin/clock.node115_base-*.o
