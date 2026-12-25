#!/bin/sh
# Rebuild the probe with the plain release recipe. usage: build.sh OUTDIR   (run from the packet directory)
set -e
here=$(cd "$(dirname "$0")" && pwd); d=$1; mkdir -p "$d"
F="--edition=2024 -Copt-level=3 -Ccodegen-units=16 -Coverflow-checks=yes"
cat > "$d/ext.rs" <<'R'
use std::hint::black_box;
#[unsafe(no_mangle)] #[inline(never)] pub fn cached_arguments() -> &'static str { black_box("x") }
#[unsafe(no_mangle)] #[inline(never)] pub fn checked_sz_to_wei(m: &u8, token: usize, sz: u64) -> Option<u64> { black_box((m, token, sz)); black_box(None) }
#[unsafe(no_mangle)] #[inline(never)] pub fn argument_summary() -> String { black_box(String::new()) }
#[unsafe(no_mangle)] #[inline(never)] pub fn opaque(a: u64, b: u64) { black_box((a, b)); }
#[unsafe(no_mangle)] pub extern "C" fn _rjem_mallocx(s: usize, _: i32) -> *mut u8 { black_box(s as *mut u8) }
#[unsafe(no_mangle)] pub extern "C" fn _rjem_sdallocx(p: *mut u8, _: usize, _: i32) { black_box(p); }
R
echo 'fn main() { l1::retain(); }' > "$d/main.rs"
rustc +1.95.0 $F -Cembed-bitcode=no --crate-type cdylib --crate-name ext -o "$d/libext.so" "$d/ext.rs"
rustc +1.95.0 $F -Clinker-plugin-lto --crate-type rlib --crate-name l1 --out-dir "$d" "$here/seed.rs"
rustc +1.95.0 $F -Clto=thin -Csave-temps --crate-name main --extern l1="$d/libl1.rlib" -L "$d" -Clink-arg=-L"$d" -Clink-arg=-lext --out-dir "$d" "$d/main.rs"
