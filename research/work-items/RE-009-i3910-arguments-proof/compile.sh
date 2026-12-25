#!/usr/bin/env bash
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1/base/src"
cd "$1"
printf '%s\n' 'pub mod build_mode;' > base/src/lib.rs
cp "${SOURCE:-$here/build_mode.rs}" base/src/build_mode.rs
cp "$here"/{expose.rs,allocator.rs} .
sysroot=$(rustc +1.95.0 --print sysroot)
commit=59807616e1fa2540724bfbac14d7976d7e4a3860
common=(--remap-path-prefix="$sysroot/lib/rustlib/src/rust=/rustc/$commit" --edition=2021 --target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=on -Csymbol-mangling-version=v0 -Cstrip=debuginfo)
rustc +1.95.0 --crate-name base --crate-type=rlib -Clinker-plugin-lto -Ccodegen-units=16 "${common[@]}" base/src/lib.rs -o libbase.rlib
rustc +1.95.0 --crate-name probe --crate-type=cdylib -Clto=thin -Ccodegen-units=1 "${common[@]}" --extern base=libbase.rlib -Cllvm-args=-import-instr-limit="${LIMIT:-190}" -Csave-temps -C link-arg=-Wl,--emit-relocs expose.rs
