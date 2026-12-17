#!/usr/bin/env bash
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
base=$PWD/research/work-items/RE-008-node115-consensus-identity-batch-17/source
harness=research/work-items/RE-008-node115-consensus-links-drop-bytes
cache=$PWD/work/link-deps
cargo +1.95.0 build --release --locked --offline -j 4 --manifest-path "$harness/Cargo.toml" --target-dir "$cache"
deps=$cache/release/deps
tokio=("$deps"/libtokio-*.rlib)
test "${#tokio[@]}" = 1
tmp=$(mktemp -d "$PWD/work/tx-close.XXXXXXXX")
for build in first second; do
    mkdir "$tmp/$build"
    (
        cd "$tmp/$build"
        common=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin
                -Ldependency="$deps" --extern="tokio=$tokio" -Ccodegen-units=2 --cap-lints allow)
        "${common[@]}" --crate-type=rlib --crate-name=messages "$base/messages.rs"
        "${common[@]}" --crate-type=cdylib --crate-name=channels --extern=messages=libmessages.rlib \
            -Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all -Cllvm-args=-threads=3 "$base/channels.rs"
    )
done
python3 -B "$packet/compare.py" "$tmp"
python3 -B "$packet/prelink.py" "$tmp"
