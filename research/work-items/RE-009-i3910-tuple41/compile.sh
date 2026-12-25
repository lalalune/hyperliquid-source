#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "${1:?repository}" && pwd)
mkdir "${2:?new output}"
out=$(cd "$2" && pwd)
rustc=$(rustup which --toolchain 1.95.0 rustc)
"$rustc" -vV
ar --version | sed -n '1p'
compile() {
  local name=$1 quote=$2 anyhow=$3 units=${4:-4}
  mkdir "$out/$name"
  (
    cd "$out/$name"
    opts=(-Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Cllvm-args=-threads=1 --cap-lints=allow
          "--remap-path-prefix=$root=/checkout")
    pkg=(--crate-type=rlib --cfg 'feature="std"' --cfg 'feature="default"' -Cembed-bitcode=yes)
    "$rustc" "${opts[@]}" "${pkg[@]}" --edition=2015 --crate-name shlex "-Cmetadata=$quote" \
       "$root/src/node115-db/vendor/shlex-1.3.0/src/lib.rs"
    "$rustc" "${opts[@]}" "${pkg[@]}" --edition=2018 --cfg std_backtrace --crate-name anyhow "-Cmetadata=$anyhow" \
       "$root/src/node115-base/vendor/anyhow-1.0.86/src/lib.rs"
    local binding=()
    if test "$name" != system; then
      "$rustc" "${opts[@]}" --edition=2021 -Cembed-bitcode=yes --crate-name jem_abi --crate-type rlib \
        "$root/research/work-items/RE-009-i3910-thin39/adapter.rs"
      binding=(--cfg jem --extern jem_abi=libjem_abi.rlib)
    fi
    echo "$name shlex=$quote anyhow=$anyhow units=$units"
    "$rustc" "${opts[@]}" --edition=2021 --crate-type=staticlib -Clto=thin "-Ccodegen-units=$units" \
       "${binding[@]}" --extern shlex=libshlex.rlib --extern anyhow=libanyhow.rlib "$here/driver.rs"
    sha256sum libdriver.a
    mapfile -t objs < <(ar t libdriver.a | grep -E '^driver\.(driver\.|core-|std-).*rcgu\.o$')
    test "${#objs[@]}" -gt 0
    ar x libdriver.a "${objs[@]}"
    case "$name" in
      main|6|8|12)
        mapfile -t debug < <(ar t libdriver.a | grep -E '^driver[.]anyhow.*-cgu[.]00[.]rcgu[.]o[.]rcgu[.]o$')
        test "${#debug[@]}" = 1
        ar x libdriver.a "${debug[@]}" ;;
    esac
  )
}
if test "${3:-}" = family; then
  for n in 6 8 12; do
    compile "$n" 01a9a8c4f355cbad 4476ca55770fb53a "$n"
  done
  exit
fi
compile main 01a9a8c4f355cbad 4476ca55770fb53a
if test "${3:-}" = controls; then
  compile system 01a9a8c4f355cbad 4476ca55770fb53a
  compile split 01a9a8c4f355cbad 4476ca55770fb53a 16
  compile quote 01a9a8c4f355cbac 4476ca55770fb53a
  compile anyway 01a9a8c4f355cbad 4476ca55770fb53b
fi
