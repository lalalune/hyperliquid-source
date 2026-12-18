#!/bin/bash
set -euo pipefail
here=$(realpath "$(dirname "$0")")
packets=$PWD/research/work-items
sink=$packets/RE-008-node115-event-sink
lines=$packets/RE-012-node115-json-line-writer
for d in "$packets/RE-008-node115-event-writer" "$sink" "$lines" "$packets/RE-008-node115-concise-cleanup"; do
    (cd "$d" && sha256sum -c --quiet MANIFEST.sha256)
done
row=$packets/RE-008-node115-event-json-row
(cd "$row" && sha256sum --check --quiet MANIFEST.sha256)
tmp=$(mktemp -d "$PWD/work/clocked-consensus.XXXXXXXX")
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
ch=("$cdp"/libchrono-*.rlib)
test "${#alloc[@]}:${#s[@]}:${#ch[@]}" = 1:1:1
itoa=$PWD/src/node115-risk-question-entry/vendor/itoa-1.0.11/src/lib.rs
opts=(--extern itoa=libitoa.rlib)
for n in serde_core indexmap memchr zmij; do
    f=("$sd"/lib"$n"-*.rlib)
    test "${#f[@]}" = 1
    opts+=(--extern "$n=$f")
done
common=(-Ldependency=. -Ldependency="$cdp" --edition=2021 -Copt-level=3 -Ccodegen-units=16
        -Coverflow-checks=yes -Cllvm-args=-threads=2 --cap-lints allow -Ldependency="$deps"
        --extern="tikv_jemallocator=$alloc" -Ldependency="$sd" --extern="serde=$s"
        --extern=serde_json=libserde_json.rlib --extern="chrono=$ch" -Crelocation-model=pie)
echo "$tmp" >&2
rustc +1.95.0 -Vv
for mode in first second control; do
    (
        mkdir -p "$tmp/$mode/probe/base"
        cd "$tmp/$mode"
        cp -r "$tmp/probe/base/src" probe/base/
        cp -r "$tmp/probe/vendor/serde_json-1.0.154" j
        python3 -B "$row/model.py" shared
        cat "$packets/RE-001-node115-clocked-writers/hex.rs" >>probe/base/src/records.rs
        cat "$here/fields.rs" >>writer.rs
        if [[ $mode == control ]]; then
            sed -i 's/w.write(now.naive_utc(), \&row(now, value));/w.write(now.naive_utc(), \&row(now, \&value));/' writer.rs
        fi
        rustc +1.95.0 --edition=2018 --crate-name itoa --crate-type rlib -Copt-level=3 \
            -Coverflow-checks=yes "$itoa" -o libitoa.rlib
        rustc +1.95.0 --edition=2021 --crate-name serde_json --crate-type rlib -Copt-level=3 \
            -Coverflow-checks=yes --cfg 'feature="std"' --cfg 'feature="preserve_order"' \
            --cfg 'feature="indexmap"' --cfg 'feature="raw_value"' --cfg 'feature="unbounded_depth"' \
            --cfg 'fast_arithmetic="64"' -Ldependency="$sd" "${opts[@]}" j/src/lib.rs -o libserde_json.rlib
        rustc +1.95.0 "${common[@]}" --crate-type=rlib --crate-name=base probe/base/src/lib.rs -o libbase.rlib
        rustc +1.95.0 "${common[@]}" --crate-name=probe -Clto=thin --crate-type=cdylib --emit=obj \
            --extern=base=libbase.rlib --cfg json -Ccodegen-units=8 -Cllvm-args=-inline-threshold=225 writer.rs
    )
done
python3 -B "$here/census.py" "$tmp" "$@"
