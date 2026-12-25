#!/usr/bin/env bash
# Build from the repository root. The bindings-only rocks-sys uses a header
# path relative to work/NAME/deps/rocks-sys. No final Rust program runs.
set -euo pipefail
name=${1:?fresh directory name under work}
[[ $name != */* ]]
root=$PWD
p=research/work-items
src=$p/RE-009-i3910-table-entry-count
out=$root/work/$name
mkdir "$out"
mkdir -p "$out"/{deps/src,probe}
cp -r "$p"/RE-009-node115-db-table-delete/{Cargo.toml,Cargo.lock,rocks-sys} "$out/deps/"
echo 'fn main() {}' >"$out/deps/src/main.rs"
cp "$src/count.rs" src/node115-base/src/build_mode.rs "$out/probe/"
sed '/^\/\/\/ Stand-in/,$d;s/, sync::LazyLock//' "$src/table.rs" >"$out/probe/table.rs"
cat >>"$out/probe/table.rs" <<'RS'
#[allow(dead_code)]
mod build_mode;

pub fn startup_word() -> &'static str {
    build_mode::cached_arguments()
}
RS
# Normalize the crate directory for the panic Location emitted by rocksdb.
rocks=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/rocksdb-0.21.0)
test "${#rocks[@]}" = 1
test -f "${rocks[0]}/src/db_iterator.rs"
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/target"
export RUSTFLAGS="--remap-path-prefix=${rocks[0]}=/home/ubuntu/hl/code_Mainnet/z_vendor/rocksdb"
cargo +1.95.0 build --offline --locked --release -j1 --manifest-path "$out/deps/Cargo.toml" \
    -p rocksdb -p tikv-jemallocator
d="$out/target/release/deps"
rlib() {
    local files=("$d"/lib"$1"-*.rlib)
    test "${#files[@]}" = 1
    echo "${files[0]}"
}
flags=(-Copt-level=3 -Coverflow-checks=yes -Clto=thin --edition 2021 -L "dependency=$d"
       --extern "rocksdb=$(rlib rocksdb)")
probe() {
    local dest="$out/$1" cfg=()
    if [[ "$1" != evm ]]; then cfg=(--cfg "$1"); fi
    mkdir "$dest"
    rustc +1.95.0 "${flags[@]}" "${cfg[@]}" --crate-type rlib --crate-name table \
        "$out/probe/table.rs" -o "$dest/libtable.rlib"
    rustc +1.95.0 "${flags[@]}" "${cfg[@]}" -Ccodegen-units=4 --crate-type staticlib \
        --crate-name probe --extern "tikv_jemallocator=$(rlib tikv_jemallocator)" \
        --extern "table=$dest/libtable.rlib" "$out/probe/count.rs" -o "$dest/probe.a"
    (
        cd "$dest"
        mapfile -t names < <(ar t probe.a | grep -E '^probe\.(probe|libtable|rocksdb|alloc|core).*rcgu\.o$')
        test "${#names[@]}" -gt 4
        ar x probe.a "${names[@]}"
        rm probe.a
    )
}
probe evm
probe hub
probe ctl_threshold
probe ctl_order
