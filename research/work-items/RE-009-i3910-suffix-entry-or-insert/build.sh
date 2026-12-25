#!/usr/bin/env bash
# build.sh OUT: dependency crates once (kept in OUT, about 250 MB), then the probe ("hub") and its
# controls. rustc 1.95.0, -Clto=thin.
# Same crates and flags as ../RE-009-i3910-table-entry-count/build.sh. OUT may be outside the
# repository. The target is not an input. Set PROBES to build a subset.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); out=${1:?output directory}
if ! test -d "$out/target/release/deps"; then
    mkdir -p "$out/a/b/deps/src"; out=$(cd "$out" && pwd)
    ln -s "$here/../../../src" "$out/src"  # rocks-sys/build.rs reads ../../../../src
    cp -r "$here"/../RE-009-node115-db-table-delete/{Cargo.toml,Cargo.lock,rocks-sys} "$out/a/b/deps/"
    echo "fn main() {}" > "$out/a/b/deps/src/main.rs"
    for p in tikv-jemallocator rocksdb; do
        CARGO_TARGET_DIR="$out/target" RUSTFLAGS="" CARGO_INCREMENTAL=0 cargo +1.95.0 build --offline \
            --release --locked -j4 --manifest-path "$out/a/b/deps/Cargo.toml" -p $p
        rm -rf "$out"/target/release/build/tikv-jemalloc-sys-*/out/build
    done
fi
out=$(cd "$out" && pwd)
d="$out/target/release/deps"
one() { local f=("$d"/lib$1-*.rlib); test "${#f[@]}" = 1; echo "${f[0]}"; }
flags=(-Copt-level=3 -Coverflow-checks=yes -Clto=thin --edition 2021 -L "dependency=$d"
       --extern "rocksdb=$(one rocksdb)")
probe() { # name cfg...
    local o="$out/$1" c=(); shift; rm -rf "$o"; mkdir "$o"
    for x in "$@"; do c+=(--cfg "$x"); done
    rustc +1.95.0 "${flags[@]}" "${c[@]}" --crate-type rlib --crate-name table "$here/table.rs" -o "$o/libtable.rlib"
    rustc +1.95.0 "${flags[@]}" "${c[@]}" -Ccodegen-units=4 --crate-type staticlib --crate-name probe \
        --extern "tikv_jemallocator=$(one tikv_jemallocator)" --extern "table=$o/libtable.rlib" \
        "$here/count.rs" -o "$o/probe.a"
    (cd "$o" && ar x probe.a $(ar t probe.a | grep -E "^probe\..*rcgu\.o$") && rm probe.a)
}
for p in ${PROBES:-hub ctl_threshold ctl_order ctl_little ctl_seek ctl_direct ctl_one_step}; do
    case $p in hub) probe hub hub ;; *) probe $p hub $p ;; esac
done
