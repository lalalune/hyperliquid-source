#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(git rev-parse --show-toplevel)
base=$here/../RE-008-node115-heartbeat-order
(cd "$base" && sha256sum --check --quiet MANIFEST.sha256)
cache=$root/work/hb
cargo +1.95.0 build --manifest-path "$base/Cargo.toml" --locked --offline --release --lib -j3 --target-dir "$cache"
deps=$cache/release/deps
libs=("$deps"/libtikv_jemallocator-*.rlib)
test "${#libs[@]}" = 1
out=$(mktemp -d "$root/work/state-rows.XXXXXXXX")
rustc +1.95.0 -Vv
flags=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin
       -Ccodegen-units=16 -Cllvm-args=-threads=3)
for pass in first second lower flat keep_first; do
    (
        mode=$pass
        if [[ $pass == first || $pass == second ]]; then mode=regular; fi
        mkdir "$out/$pass"
        cd "$out/$pass"
        rustc "${flags[@]}" --crate-type=rlib --cfg "$mode" "$here/order.rs"
        rustc "${flags[@]}" -Crelocation-model=pie --crate-name=query --emit=obj --cfg "$mode" \
            --extern "tikv_jemallocator=${libs[0]}" "-Ldependency=$deps" --extern order=liborder.rlib "$here/main.rs"
    )
done
python3 -B "$here/census.py" "$out" "$@"
