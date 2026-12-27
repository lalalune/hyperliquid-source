#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mktemp -d work/slot-collect.XXXXXXXX)
trap 'rm -rf "$out"' EXIT
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=2)
rustc +1.95.0 -Vv
rustc +1.95.0 "${flags[@]}" --test "$here/slots.rs" -o "$out/test-slots"
"$out/test-slots"
rustc +1.95.0 "${flags[@]}" --out-dir "$out" --crate-name=p --crate-type=rlib "$here/slots.rs"
rustc +1.95.0 "${flags[@]}" --out-dir "$out" --crate-name=m --crate-type=bin -Clto=thin -Clinker=true \
    -Csave-temps --extern p="$out/libp.rlib" "$here/main.rs"
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16
       -Cllvm-args=-inline-threshold=100 --remap-path-prefix "$here=probe" --cfg spot)
rustc +1.95.0 "${flags[@]}" --test "$here/spot.rs" -o "$out/test-spot"
"$out/test-spot"
mkdir "$out/spot"
rustc +1.95.0 "${flags[@]}" --out-dir "$out/spot" --crate-name=p --crate-type=rlib "$here/spot.rs"
rustc +1.95.0 "${flags[@]}" --out-dir "$out/spot" --crate-name=m --crate-type=bin -Clto=thin -Clinker=true \
    -Csave-temps --extern p="$out/spot/libp.rlib" "$here/main.rs"
python3 -B "$here/replay.py" --objects "$out" "$@"
