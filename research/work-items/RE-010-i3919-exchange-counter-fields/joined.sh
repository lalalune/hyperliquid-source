#!/usr/bin/env bash
# Input is an independent build of the Locus Stamp packet.
set -euo pipefail
p=research/work-items/RE-010-i3919-exchange-counter-fields
s=research/work-items/RE-010-i3919-exchange-locus-sinks
out=$1/joined
mkdir "$out"
d=$1/release/deps
c=$1/stamp
b=$1/borrow
# The wrappers share their representation. Only their sharing pattern changes.
cat "$p/counter.rs" >"$out/counter.rs"
sed 's/struct Count/struct Value/' "$p/counter.rs" >>"$out/counter.rs"
sed 's/n: u64,/n: Count,/' "$s/locus.rs" >"$out/clock.rs"
echo 'use counter::Count;' >>"$out/clock.rs"
cat >"$out/locus.rs" <<'RS'
#![forbid(unsafe_code)]
use serde::Serialize;
pub use clock::Stamp;
use counter::Value;
fn omit<T: Default + PartialEq>(v: &T) -> bool { *v == T::default() }
RS
sed 's/: u64,/: Value,/' "$p/group.rs" >>"$out/locus.rs"
cat "$p/record.rs" >>"$out/locus.rs"
args=(--edition=2021 -O -Coverflow-checks=yes -L "dependency=$d" -L "dependency=$c"
      -L "dependency=$b" -L "dependency=$out" --extern "serde=$(echo "$d"/libserde-*.rlib)"
      --extern "rmp_serde=$b/librmp_serde.rlib" --out-dir "$out")
lib=("${args[@]}" -Cembed-bitcode=yes --crate-type=rlib)
rustc +1.95.0 "${lib[@]}" "$out/counter.rs"
rustc +1.95.0 "${lib[@]}" --extern "counter=$out/libcounter.rlib" \
    --extern "chrono=$c/libchrono.rlib" "$out/clock.rs"
rustc +1.95.0 "${lib[@]}" --extern "clock=$out/libclock.rlib" \
    --extern "counter=$out/libcounter.rlib" "$out/locus.rs"
rustc +1.95.0 "${args[@]}" -Ccodegen-units=2 -Csave-temps -Clto=thin -Clinker=true \
    --crate-name borrow --extern "locus=$out/liblocus.rlib" "$p/outer.rs"
