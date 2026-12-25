#!/usr/bin/env bash
# Make the I/O payload's address escape in the same Rust program.
set -euo pipefail
root=$PWD
out=$(cd "${1:?errors41 scratch directory}" && pwd)
rustc=$(rustup which --toolchain 1.95.0 rustc)
deps=$out/control/main
for units in "${@:2}"; do
    dir=$out/io$units
    mkdir "$dir"
    (
        cd "$dir"
        "$rustc" -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Cllvm-args=-threads=1 \
            --cap-lints=allow "--remap-path-prefix=$root=/checkout" --edition=2021 --crate-type=staticlib \
            -Clto=thin "-Ccodegen-units=$units" --cfg io --cfg jem --extern "jem_abi=$deps/libjem_abi.rlib" \
            --extern "shlex=$deps/libshlex.rlib" --extern "anyhow=$deps/libanyhow.rlib" "$out/driver.rs"
        sha256sum libdriver.a
        mapfile -t names < <(ar t libdriver.a | grep -E '^driver[.]driver[.].*rcgu[.]o$')
        test "${#names[@]}" -gt 0
        ar x libdriver.a "${names[@]}"
    )
    python3 -B research/work-items/RE-009-i3910-errors41/capture.py "$dir/io.json" io="$dir"
    python3 -B - "$dir/io.json" <<'PY'
import json
import sys
with open(sys.argv[1]) as h:
    m = json.load(h)["io"]["types"]["io"]
for k in (m["methods"][0], m["payload"][0], m["exceptional_payload"][0]):
    print(k["size"], k["sha256"], k["unit"], k["section"])
PY
done
