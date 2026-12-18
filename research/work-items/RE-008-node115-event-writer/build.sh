#!/bin/bash
set -euo pipefail
here=$(realpath "$(dirname "$0")")
packets=$PWD/research/work-items
sink=$packets/RE-008-node115-event-sink
lines=$packets/RE-012-node115-json-line-writer
for d in "$sink" "$lines" "$packets/RE-008-node115-concise-cleanup"; do
    (cd "$d" && sha256sum -c --quiet MANIFEST.sha256)
done
tmp=$(mktemp -d "$PWD/work/event-writer.XXXXXXXX")
cp -r "$lines/probe" "$tmp/"
cp -r src/node115-base/vendor/chrono-0.4.38 "$tmp/probe/chrono"
cp -r src/node-runtime/vendor "$tmp/probe/vendor"
cargo +1.95.0 build -j3 --offline --locked --release --target-dir "$PWD/work/event-chrono" \
    --manifest-path "$tmp/probe/Cargo.toml" -p base
cargo +1.95.0 build -j3 --offline --locked --release --target-dir "$PWD/work/link-deps" \
    --manifest-path "$packets/RE-008-node115-consensus-links-drop-bytes/Cargo.toml"
cargo +1.95.0 build -j3 --offline --locked --release --target-dir "$PWD/work/concise-deps" -p cons \
    --manifest-path "$packets/RE-008-node115-consensus-json-value-serialize/harness/Cargo.toml"
deps=$PWD/work/link-deps/release/deps
sd=$PWD/work/concise-deps/release/deps
cdp=$PWD/work/event-chrono/release/deps
alloc=("$deps"/libtikv_jemallocator-*.rlib)
s=("$sd"/libserde-*.rlib)
sj=("$sd"/libserde_json-*.rlib)
ch=("$cdp"/libchrono-*.rlib)
test "${#alloc[@]}:${#s[@]}:${#sj[@]}:${#ch[@]}" = 1:1:1:1
common=(--edition=2021 -Copt-level=3 -Ccodegen-units=16 -Coverflow-checks=yes -Cllvm-args=-threads=3
        --cap-lints allow -Ldependency="$cdp" -Ldependency="$deps" -Ldependency="$sd"
        --extern="tikv_jemallocator=$alloc" --extern="serde=$s" --extern="serde_json=$sj"
        --extern="chrono=$ch" -Crelocation-model=pie)
rustc +1.95.0 -Vv
echo "$tmp" >&2
for mode in first second direct no_flag; do
    (
        mkdir "$tmp/$mode"
        cd "$tmp/$mode"
        opts=()
        if [[ $mode == direct ]]; then opts=(--cfg direct); fi
        cp -r "$tmp/probe/base/src" base
        python3 -B "$sink/model.py" first
        python3 -B "$here/join.py" base "$mode"
        rustc +1.95.0 "${common[@]}" --crate-type=rlib --crate-name=base base/lib.rs -o libbase.rlib
        rustc +1.95.0 "${common[@]}" --crate-name=probe -Clto=thin --crate-type=cdylib --emit=obj \
            --extern=base=libbase.rlib --cfg json "${opts[@]}" -Cllvm-args=-inline-threshold=225 model.rs
    )
done
python3 -B "$here/census.py" "$tmp" "$@"
