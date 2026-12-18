#!/bin/bash
# Materialize the scalar specialization from the locked state harness and its actual rlibs.
set -eu
h=research/work-items/RE-008-alt-state-type-decoders/harness/state
out=$1/scalar
mkdir -p "$out"
p=$1/x86_64-unknown-linux-gnu/release/deps
{
    echo 'use serde::{Deserialize as De, de::value::U8Deserializer};'
    echo 'use rmp_serde::decode::Error;'
    echo 'use std::net::Ipv4Addr;'
    sed -n '9,13p' "$h/l/src/fam.rs"
    echo '#[no_mangle] pub static DE: fn(U8Deserializer<Error>) -> Result<SentryIps,Error> = SentryIps::deserialize;'
    head -89 "$h/b/src/main.rs"
    cat <<'RS'
#[no_mangle] pub static ARGS: fn(std::fmt::Arguments<'static>) -> Error = <Error as serde::de::Error>::custom::<std::fmt::Arguments<'static>>;
#[no_mangle] pub static TEXT: fn(&'static str) -> Error = <Error as serde::de::Error>::custom::<&'static str>;
fn main() { std::hint::black_box((DE, ARGS, TEXT)); }
RS
} > "$out/u8bin.rs"
serde=("$p"/libserde-*.rlib)
rmp=("$p"/librmp_serde-*.rlib)
test "${#serde[@]}" = 1 && test "${#rmp[@]}" = 1 || exit 1
rustc +1.95.0 --edition 2021 --crate-type bin -Clto=thin -Csave-temps -Clinker=true \
    -Ccodegen-units=2 -Copt-level=3 -Coverflow-checks=true -Csymbol-mangling-version=v0 \
    -L dependency="$p" -L dependency="$1/release/deps" --extern serde="$serde" --extern rmp_serde="$rmp" \
    --out-dir "$out" "$out/u8bin.rs" -Cllvm-args=-inline-threshold=75 -Cllvm-args=-threads=3
