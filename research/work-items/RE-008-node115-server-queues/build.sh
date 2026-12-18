#!/usr/bin/env bash
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
base=$PWD/research/work-items/RE-008-node115-consensus-identity-batch-17/source/messages.rs
cache=$PWD/work/link-deps
cargo +1.95.0 build --release --locked --offline -j4 --target-dir "$cache" \
    --manifest-path research/work-items/RE-008-node115-consensus-links-drop-bytes/Cargo.toml
deps=$cache/release/deps
tokio=("$deps"/libtokio-*.rlib)
alloc=("$deps"/libtikv_jemallocator-*.rlib)
test "${#tokio[@]}" = 1
test "${#alloc[@]}" = 1
tmp=$(mktemp -d "$PWD/work/server-queues.XXXXXXXX")
common=(rustc +1.95.0 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Cllvm-args=-threads=4
        -Ldependency="$deps" --extern="tokio=$tokio" --cap-lints allow)
model=(--emit=obj -Crelocation-model=pie --extern="tikv_jemallocator=$alloc")
for build in first second; do
    out="$tmp/$build"
    mkdir "$out"
    "${common[@]}" --edition=2021 -Ccodegen-units=2 --crate-type=rlib --crate-name=messages --out-dir="$out" "$base"
    "${common[@]}" "${model[@]}" --edition=2021 -Ccodegen-units=1 -Csave-temps --crate-name=meter \
        -Cllvm-args=-import-instr-limit=500 --extern="messages=$out/libmessages.rlib" --out-dir="$out" "$packet/meter.rs"
    "${common[@]}" "${model[@]}" --edition=2024 -Ccodegen-units=16 --crate-name=drain \
        --out-dir="$out" "$packet/drain.rs"
done
python3 -B "$packet/compare.py" "$tmp"
