#!/usr/bin/env bash
# Compile the peer operation against the two sets of rlibs from build.sh.
set -euo pipefail
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
out=$(cd "$1" && pwd)
dep=$out/tracker/target/release/deps
locks=$out/park/release/deps
cd "$here"
flags=(--edition=2024 -C opt-level=3 -C codegen-units=3 -C overflow-checks=yes
       -C llvm-args=-threads=2 -L "dependency=$locks" -L "dependency=$dep")
for name in base node115_base tikv_jemallocator anyhow parking_lot; do
    dir=$dep
    if [[ $name = parking_lot ]]; then dir=$locks; fi
    match=("$dir"/lib"$name"-*.rlib)
    [[ ${#match[@]} = 1 && -f ${match[0]} ]]
    flags+=(--extern "$name=${match[0]}")
done
for mode in main no_minimum wrong_threshold; do
    mkdir "$out/$mode"
    args=("${flags[@]}" -C save-temps --out-dir "$out/$mode")
    if [[ $mode != main ]]; then args+=(--cfg "$mode"); fi
    rustc +1.95.0 "${args[@]}" --crate-name report --crate-type lib -C embed-bitcode=yes report.rs
    rustc +1.95.0 "${args[@]}" --crate-name peer_counter -C lto=thin \
        --extern "report=$out/$mode/libreport.rlib" peer.rs
done
rustc +1.95.0 "${flags[@]}" --crate-name peer_counter -C lto=thin \
    --extern "report=$out/main/libreport.rlib" --test -o "$out/tests" peer.rs
"$out/tests" --test-threads=1
