#!/usr/bin/env bash
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
deps=$(cd "${1:?account visitor release deps directory}" && pwd)
out=${2:?fresh output directory}
mkdir "$out"
cp "$src/main.rs" "$src/display.rs" "$out/"
rlibs=("$deps"/librmp-*.rlib)
test "${#rlibs[@]}" = 1
rustc +1.95.0 -Vv
printf 'rmp archive '
sha256sum < "${rlibs[0]}"
flags=(--edition=2021 --crate-name encoder -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1
       -L "dependency=$deps" --extern rmp="${rlibs[0]}")
(
    cd "$out"
    rustc +1.95.0 "${flags[@]}" --crate-type=lib --emit=obj display.rs -o display.o
    rustc +1.95.0 "${flags[@]}" -Clto=thin -Csave-temps main.rs -o encoder
    nm -S display.o encoder.encoder.*rcgu.o | grep ValueWriteError
)
python3 -B "$src/capture.py" "$out" > "$out/display.json"
printf 'display.json '
sha256sum < "$out/display.json"
