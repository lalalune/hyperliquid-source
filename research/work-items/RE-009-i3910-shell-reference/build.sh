#!/usr/bin/env bash
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
deps=$(cd "$1" && pwd)
mkdir "$2"
d=$(cd "$2" && pwd)
profile=$3
units=20
case $profile in
    selected|inline-drop|collect|no-lookup) ;;
    units16) units=16 ;;
    *) exit 2 ;;
esac
python3 -B "$p/generate.py" "$d/probe" "$profile"
reg="$PWD/research/work-items/RE-001-node115-foundation-registration-retry"
cd "$d"
g="$deps/gen/target/release/deps"
jem=("$deps"/gen/target/release/build/tikv-jemalloc-sys-*/out/lib/libjemalloc_pic.a)
test "${#jem[@]}" = 1 && test -f "${jem[0]}" || exit 1
sha256sum "${jem[0]}"
other=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Cembed-bitcode=yes -Crelocation-model=pic --crate-type=rlib --cfg split -L "dependency=$g")
rustc +1.95.0 --crate-name clock "${other[@]}" --extern "chrono=$(echo "$g"/libchrono-*.rlib)" "$reg/clock.rs"
rustc +1.95.0 --crate-name generator "${other[@]}" --extern "rand=$(echo "$g"/librand-*.rlib)" --extern "clock=$d/libclock.rlib" "$reg/generator.rs"
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 -Awarnings
       -L "$deps" -L "dependency=$deps/gen/target/release/deps"
       --extern "anyhow=$deps/libanyhow.rlib" --extern "shlex=$deps/libshlex.rlib"
       -L "$d" --extern "generator=$d/libgenerator.rlib")
rustc +1.95.0 --crate-type=rlib --crate-name=base -Ccodegen-units="$units" "${flags[@]}" probe/base/lib.rs
rustc +1.95.0 --crate-type=bin --crate-name=app -Clto=thin -Ccodegen-units=256 -Csave-temps \
   "${flags[@]}" --extern "jem_shim=$deps/libjem_shim.rlib" --extern "base=$d/libbase.rlib" \
   -Clink-arg="${jem[0]}" probe/main.rs
mkdir objects
mv app*.o objects/
test -x app
file app
sha256sum app
nm -u app | awk '/_rjem_/{print; bad=1} END {exit bad}'
