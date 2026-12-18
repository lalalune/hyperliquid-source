#!/usr/bin/env bash
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
cache=$PWD/work/link-deps
cargo +1.95.0 build --release --locked --offline -j4 --target-dir "$cache" \
    --manifest-path research/work-items/RE-008-node115-consensus-links-drop-bytes/Cargo.toml
deps=$cache/release/deps
tokio=("$deps"/libtokio-*.rlib)
alloc=("$deps"/libtikv_jemallocator-*.rlib)
test "${#tokio[@]}" = 1
test "${#alloc[@]}" = 1
tmp=$(mktemp -d "$PWD/work/server-votes.XXXXXXXX")
base=$PWD/research/work-items/RE-008-node115-consensus-identity-batch-18/source
common=(rustc +1.95.0 --target=x86_64-unknown-linux-gnu --edition=2021 -Copt-level=3
        -Coverflow-checks=yes -Clto=thin -Cllvm-args=-threads=3 --cap-lints allow
        -Ldependency="$deps" --extern="tokio=$tokio")
for build in first second negative; do
    out=$tmp/$build
    mkdir -p "$out"
    "${common[@]}" -Ccodegen-units=2 --crate-type=rlib --crate-name=messages \
        --out-dir="$out" "$base/messages.rs"
    limit=100
    if [[ "$build" == negative ]]; then limit=225; fi
    "${common[@]}" -Ccodegen-units=1 --crate-type=cdylib -Csave-temps \
        --extern="messages=$out/libmessages.rlib" --emit=obj --extern="tikv_jemallocator=$alloc" \
        --crate-name=probe -Crelocation-model=pie -Cllvm-args=-import-instr-limit=100 \
        -Cllvm-args=-inline-threshold="$limit" --out-dir="$out" "$packet/votes.rs"
    units=2
    if [[ "$build" == negative ]]; then units=1; fi
    mkdir "$out/slice"
    "${common[@]}" -Ccodegen-units="$units" --crate-type=cdylib -Csave-temps \
        --extern="messages=$out/libmessages.rlib" --emit=obj --extern="tikv_jemallocator=$alloc" \
        --crate-name=probe -Crelocation-model=pie -Cllvm-args=-import-instr-limit=100 \
        -Cllvm-args=-inline-threshold=225 --out-dir="$out/slice" "$packet/slice.rs"
done
python3 -B "$packet/census.py" "$tmp" "$@"
