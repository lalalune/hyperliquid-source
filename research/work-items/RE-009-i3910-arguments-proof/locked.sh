#!/usr/bin/env bash
# Additional allocator control. Run after the earlier locked Cargo build.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
prior=$(cd "$1" && pwd)
release=$(cd "$2"/target/release && pwd)
test -f "$release/build_mode_app"
mkdir -p "$3/base/src"
cd "$3"
cp "$prior/harness/base/src/lib.rs" base/src/lib.rs
cp "$here/build_mode.rs" base/src/build_mode.rs
cp "$prior/harness/app/src/main.rs" main.rs
tikv=("$release"/deps/libtikv_jemallocator-*.rlib)
native=("$release"/build/*/out/lib/libjemalloc_pic.a)
test "${#tikv[@]}" = 1 && test "${#native[@]}" = 1 || exit 1
sysroot=$(rustc +1.95.0 --print sysroot)
commit=59807616e1fa2540724bfbac14d7976d7e4a3860
opts=(-Copt-level=3 -Coverflow-checks=on -Cstrip=debuginfo --edition=2021 -Csymbol-mangling-version=v0
      -C link-arg=-Wl,--emit-relocs --remap-path-prefix="$sysroot/lib/rustlib/src/rust=/rustc/$commit")
rustc +1.95.0 --crate-name base --crate-type=rlib -Clinker-plugin-lto -Ccodegen-units=16 "${opts[@]}" base/src/lib.rs -o libbase.rlib
rustc +1.95.0 --crate-name build_mode_app --crate-type=bin -Clto=thin -Ccodegen-units=16 "${opts[@]}" \
    --extern base=libbase.rlib --extern tikv_jemallocator="${tikv[0]}" \
    -Ldependency="$release/deps" -Lnative="$(dirname "${native[0]}")" \
    -Cllvm-args=-import-instr-limit=190 -Csave-temps main.rs -o probe
python3 -B "$here/locked.py" .
