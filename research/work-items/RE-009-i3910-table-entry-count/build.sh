#!/usr/bin/env bash
# build.sh OUT: dependency crates once, then the probe as linked by the EVM tables ("evm"), by the
# block hub tables ("hub") and three controls. rustc 1.95.0, -Clto=thin, no target input.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); out=${1:?fresh output directory}
mkdir "$out"; out=$(cd "$out" && pwd)
mkdir -p "$out/deps/src"
cp -r "$here"/../RE-009-node115-db-table-delete/{Cargo.toml,Cargo.lock,rocks-sys} "$out/deps/"
echo 'fn main() {}' > "$out/deps/src/main.rs"
export CARGO_TARGET_DIR="$out/target" RUSTFLAGS="" CARGO_INCREMENTAL=0
cargo +1.95.0 build --offline --release --locked -j4 --manifest-path "$out/deps/Cargo.toml" \
    -p rocksdb -p tikv-jemallocator
d="$out/target/release/deps"
one() { local f=("$d"/lib$1-*.rlib); test "${#f[@]}" = 1; echo "${f[0]}"; }
flags=(-Copt-level=3 -Coverflow-checks=yes -Clto=thin --edition 2021 -L "dependency=$d"
       --extern "rocksdb=$(one rocksdb)")
probe() { # name cfg...
    local o="$out/$1" c=(); shift; mkdir "$o"
    for x in "$@"; do c+=(--cfg "$x"); done
    rustc +1.95.0 "${flags[@]}" "${c[@]}" --crate-type rlib --crate-name table "$here/table.rs" -o "$o/libtable.rlib"
    rustc +1.95.0 "${flags[@]}" "${c[@]}" -Ccodegen-units=4 --crate-type staticlib --crate-name probe \
        --extern "tikv_jemallocator=$(one tikv_jemallocator)" --extern "table=$o/libtable.rlib" \
        "$here/count.rs" -o "$o/probe.a"
    (cd "$o" && ar x probe.a $(ar t probe.a | grep -E '^probe\..*rcgu\.o$') && rm probe.a)
}
probe evm
probe hub hub
probe ctl_threshold ctl_threshold
probe ctl_order ctl_order
