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
tmp=$(mktemp -d "$PWD/work/listener-cert.XXXXXXXX")
base=$packet/../RE-008-node115-consensus-identity-batch-18/source
common=(rustc +1.95.0 --target=x86_64-unknown-linux-gnu --edition=2021 -Copt-level=3
        -Coverflow-checks=yes -Clto=thin -Cllvm-args=-threads=3 --cap-lints allow
        -Ldependency="$deps" --extern="tokio=$tokio")
for build in first second; do
    out=$tmp/$build
    mkdir -p "$out"/{tree,control,step}
    "${common[@]}" -Ccodegen-units=2 --crate-type=rlib --crate-name=messages \
        --out-dir="$out" "$base/messages.rs"
    driver=(-Ccodegen-units=1 --crate-type=cdylib -Csave-temps --extern="messages=$out/libmessages.rlib")
    for mode in tree control; do
        "${common[@]}" "${driver[@]}" --emit=obj --extern="tikv_jemallocator=$alloc" \
            --crate-name=probe -Cllvm-args=-inline-threshold=225 --cfg="$mode" \
            --out-dir="$out/$mode" "$packet/probe.rs"
    done
    "${common[@]}" "${driver[@]}" --crate-name=channels -Clink-arg=-Wl,--unresolved-symbols=ignore-all \
        --out-dir="$out/step" "$base/channels.rs"
done
python3 -B "$packet/compare.py" "$tmp"
