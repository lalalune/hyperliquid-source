#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# RE-007 #3916. From the repository root. Only the --test pass runs code.
set -euo pipefail
p=$(dirname "$0")
out=${1:?supply a fresh output directory}
rust=(rustc +1.95.0 -O --edition=2021 -Coverflow-checks=yes)
if [[ ${2-} != --test ]]; then
    export CFLAGS=-g0
    cargo +1.95.0 rustc --locked --offline --release -j1 \
        --manifest-path src/node115-risk-spot-keyed-refresh/Cargo.toml \
        --target-dir "$out" -p tikv-jemallocator --lib -- -Cembed-bitcode=yes
    deps=$out/release/deps
    libs=("$deps"/libtikv_jemallocator-*.rlib)
    test "${#libs[@]}" = 1 && test -f "${libs[0]}" || exit 1
fi
build() {
    local dir=$out/$1
    echo "route $*"
    shift
    if [[ $tests == yes ]]; then
        "${rust[@]}" --test "$@" "$p/route.rs" -o "$dir/fixtures"
        "$dir/fixtures" --test-threads=1
    else
        for run in a b; do
            mkdir -p "$dir"
            mkdir "$dir/$run"
            "${rust[@]}" "$@" -Ccodegen-units=16 -Csave-temps -Clinker=true \
                -Ldependency="$deps" --extern tikv_jemallocator="${libs[0]}" \
                "$p/route.rs" -o "$dir/$run/route"
        done
    fi
}
tests=no
if [[ ${2-} == --test ]]; then tests=yes; fi
build 22e7620 --cfg separate
build 22e7ad0 --cfg separate --cfg prefixed
build 5af0760 --cfg wide --cfg prefixed
build 5af0be0 --cfg prefixed
build 5af1060 --cfg wide
build 5af14e0
