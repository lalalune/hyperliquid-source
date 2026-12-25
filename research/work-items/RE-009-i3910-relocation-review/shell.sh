#!/bin/sh
# Same source units and flags as storage-dec24-shell-files/verify.py build([]).
set -eu
d=$PWD/research/work-items/RE-009-i3910-storage-dec24-shell-files/harness
src=$PWD/src
mkdir -p shell
cd shell
compile_unit() {
    edition=$1
    shift
    rustc +1.95.0 "--edition=$edition" -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 -Awarnings "$@"
}
compile_unit 2018 --crate-type=rlib --crate-name anyhow --cfg std_backtrace --cfg 'feature="std"' \
    --cfg 'feature="default"' "$src/node115-base/vendor/anyhow-1.0.86/src/lib.rs"
compile_unit 2015 --crate-type=rlib --crate-name shlex --cfg 'feature="std"' \
    --cfg 'feature="default"' "$src/node115-db/vendor/shlex-1.3.0/src/lib.rs"
compile_unit 2021 --crate-type=rlib --crate-name=jem_shim "$d/jem_shim.rs"
set -- -L "$PWD" --extern "anyhow=$PWD/libanyhow.rlib" --extern "shlex=$PWD/libshlex.rlib"
compile_unit 2021 --crate-type=rlib --crate-name=base -Ccodegen-units=256 "$@" "$d/base/lib.rs"
compile_unit 2021 --crate-type=bin --crate-name=app -Clto=thin -Ccodegen-units=256 -Csave-temps \
    -Clink-arg=-Wl,--unresolved-symbols=ignore-all "$@" --extern "base=$PWD/libbase.rlib" \
    --extern "jem_shim=$PWD/libjem_shim.rlib" "$d/main.rs"
