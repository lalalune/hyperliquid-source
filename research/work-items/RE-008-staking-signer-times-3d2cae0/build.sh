#!/usr/bin/env bash
set -euo pipefail
here=$(dirname "$0")
out=${1:?fresh directory under work}
base=research/work-items/RE-008-staking-state-json-3c38550
bash "$base/build.sh" "$out"
python3 -B "$base/census.py" "$out" >"$out/base.log"
cmp "$base/offline.log" "$out/base.log"
cp "$base/state.rs" "$out/src/test.rs"
mkdir "$out/json"
cp -r src/node-runtime/vendor/serde_json-1.0.154/src "$out/json/src"
python3 "$here/profile.py" "$out"
cd "$out"
deps=target/x86_64-unknown-linux-gnu/release/deps
libraries() {
    args=()
    for lib in "$@"; do
        file=("$deps"/lib"$lib"-*.rlib)
        test "${#file[@]}" = 1
        args+=(--extern "$lib=${file[0]}")
    done
}
flags=(--edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes
       -L dependency="$deps" -L dependency=target/release/deps -Ccodegen-units=16)
libraries serde_core itoa memchr zmij
rustc +1.95.0 "${flags[@]}" --crate-name=serde_json --crate-type=lib -Cembed-bitcode=yes \
    "${args[@]}" --cfg 'feature="raw_value"' --cfg 'feature="std"' --cfg 'feature="unbounded_depth"' \
    --cfg 'fast_arithmetic="64"' --out-dir json json/src/lib.rs
libraries serde rmp_serde indexmap rustc_hash chrono const_hex tikv_jemallocator
for mode in outlined inline; do
    cp "$mode.rs" src/l1_map.rs
    mkdir "$mode"
    rustc +1.95.0 "${flags[@]}" -Clto=thin -Csave-temps -Clinker=true -Cllvm-args=-threads=3 \
        --extern serde_json=json/libserde_json.rlib --crate-name=p --crate-type=cdylib \
        "${args[@]}" --out-dir "$mode" src/test.rs
done
