#!/bin/bash
# Linux x86-64, repository root. Build only the RT subset needed for spawn_blocking.
set -euo pipefail
out=${1:?supply a fresh output folder}
mkdir "$out"
p=$(dirname "$0")
v=src/node115-db/vendor
pin=src/net-utils/vendor/pin-project-lite-0.2.19
rustc +1.95.0 -Vv
flags=(-O -Ccodegen-units=1 -Cllvm-args=-threads=1 -Coverflow-checks=yes --target=x86_64-unknown-linux-gnu)
compile_lib() {
    local name=$1 root=$2 edition=$3
    shift 3
    rustc +1.95.0 "${flags[@]}" --crate-type=rlib --crate-name="$name" --edition="$edition" \
        --cap-lints allow "$root/src/lib.rs" -o "$out/lib$name.rlib" "$@"
}
compile_lib pin_project_lite "$pin" 2018
compile_lib tokio "$v/tokio-1.52.3" 2021 --cfg 'feature="rt"' --extern "pin_project_lite=$out/libpin_project_lite.rlib"
compile_lib base64 "$v/base64-0.20.0" 2021 --cfg 'feature="std"' --cfg 'feature="alloc"'
compile_lib shlex "$v/shlex-1.3.0" 2015 --cfg 'feature="std"'
rustc +1.95.0 "${flags[@]}" --edition=2021 --crate-name=storage_inputs --crate-type=lib \
    -L "dependency=$out" --extern "tokio=$out/libtokio.rlib" --extern "base64=$out/libbase64.rlib" \
    --extern "shlex=$out/libshlex.rlib" --emit=obj "$p/probe.rs" -o "$out/probe.o"
