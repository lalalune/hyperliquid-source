#!/usr/bin/env bash
# From the repository root on Linux x86-64. Never run any of the compiled binaries.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
items=$(dirname "$here")
root=$(cd "$items/../.." && pwd)
cd "$root"
out=${1:?new output directory under work}
mkdir "$out"
out=$(cd "$out" && pwd)
test "$(uname -sm)" = 'Linux x86_64'
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
unset CARGO_ENCODED_RUSTFLAGS RUSTFLAGS CARGO_TARGET_DIR
rustc +1.95.0 -vV
gcc-13 --version | head -n1
cargo_build() {
    cargo +1.95.0 build -j1 --locked --release --offline --manifest-path "$1/Cargo.toml" --target-dir "$2" "${@:3}"
}
# Reuse locked dependency graphs. The first one emits RocksDB bindings only.
CARGO_ENCODED_RUSTFLAGS="-Cembed-bitcode=yes"$'\x1f'"-Coverflow-checks=yes"$'\x1f'"--cap-lints=allow"$'\x1f'"--remap-path-prefix=$root=/checkout" \
    cargo_build "$items/RE-009-i3910-archive-private-placement" "$out/base" \
      -p rmp-serde -p serde -p rocksdb -p chrono -p tikv-jemallocator
d="$out/base/release/deps"
t="$out/resid-build/release/deps"
v="$out/visit"
db="$root/src/node115-db/vendor"
mkdir "$out"/{ffi,paths,residual,task,visit,bridge}
flags=(+1.95.0 -O -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin -Cllvm-args=-threads=1 -L "dependency=$d")
# Each --extern is deliberately pinned to a single rlib.
lib() {
    local libs=("$1"/lib"$2"-*.rlib)
    test "${#libs[@]}" = 1 && test -f "${libs[0]}"
    printf '%s\n' "${libs[0]}"
}
unpack() (
    cd "$1"
    mapfile -t members < <(ar t "$2" | grep -E "$3")
    test "${#members[@]}" -gt 0
    ar x "$2" "${members[@]}"
    rm "$2"
)
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes --crate-type rlib --crate-name base64 \
    --cfg 'feature="alloc"' --cfg 'feature="std"' -Cembed-bitcode=yes --cap-lints allow \
    "$db/base64-0.20.0/src/lib.rs" -o "$out/ffi/libbase64.rlib"
common=(--extern "rocksdb=$(lib "$d" rocksdb)" --extern "tikv_jemallocator=$(lib "$d" tikv_jemallocator)")
rustc "${flags[@]}" --edition=2021 "${common[@]}" --extern "rmp_serde=$(lib "$d" rmp_serde)" \
    --extern "base64=$out/ffi/libbase64.rlib" --crate-type=staticlib --crate-name=ffi "$here/probe.rs" -o "$out/ffi/ffi.a"
unpack "$out/ffi" ffi.a '^ffi\.(ffi|base64|rocksdb|rmp_serde).*rcgu.o$'
rustc "${flags[@]}" --edition=2024 "${common[@]}" -Clinker=true -Csave-temps \
    --crate-name=hl_rocks_probe "$items/RE-009-i3910-rocksdb-crate-census/harness/src/main.rs" --out-dir "$out/paths"
RUSTFLAGS="-C save-temps" cargo_build "$items/RE-009-i3910-storage-residual-rebuilds/harness" "$out/resid-build"
cp "$t"/hl_resid_probe-*hl_resid_probe*rcgu.o "$out/residual/"
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes --crate-name tokio --crate-type rlib \
    --cfg 'feature="rt"' --cfg 'feature="sync"' -Cembed-bitcode=yes --cap-lints allow \
    --extern "pin_project_lite=$(lib "$t" pin_project_lite)" -L "dependency=$t" \
    "$db/tokio-1.52.3/src/lib.rs" -o "$out/task/libtokio.rlib"
rustc "${flags[@]}" --edition=2021 "${common[@]}" -L "dependency=$t" --extern "serde=$(lib "$d" serde)" \
    --extern "tokio=$out/task/libtokio.rlib" --crate-type=staticlib --crate-name=generic \
    "$here/generic.rs" -o "$out/task/generic.a"
unpack "$out/task" generic.a '^generic\.generic.*rcgu.o$'
RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo_build "$items/RE-008-alt-global-votes/harness" "$out/visit-build"
deps="$out/visit-build/release/deps"
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes --crate-name=bytes --crate-type=rlib \
    --cfg 'feature="std"' -Cembed-bitcode=yes -Clinker-plugin-lto \
    "$root/src/node115-l1-block-number-precompile/vendor/bytes-1.11.1/src/lib.rs" --out-dir "$v"
tx=(+1.95.0 --edition=2021 -O -Coverflow-checks=yes -Csymbol-mangling-version=v0 -Ccodegen-units=4 \
    -Cllvm-args=-import-instr-limit=120 -L "dependency=$deps" --out-dir "$v" -L "dependency=$v" --extern "bytes=$v/libbytes.rlib")
for pkg in serde rmp_serde tikv_jemallocator; do tx+=(--extern "$pkg=$(lib "$deps" "$pkg")"); done
(
    cd "$items/RE-001-node115-system-tx-visitor"
    rustc "${tx[@]}" --crate-type=rlib -Clinker-plugin-lto -Cembed-bitcode=yes probe.rs
    rustc "${tx[@]}" -Clinker=true -Csave-temps -Clto=thin --extern "probe=$v/libprobe.rlib" root.rs
)
CC=gcc-13 RUSTFLAGS="-C link-arg=-Wl,--emit-relocs --remap-path-prefix=$root=." \
    cargo +1.95.0 rustc --release --offline --locked --manifest-path "$items/RE-009-i3910-b-root-dispatch/Cargo.toml" \
    --target-dir "$out/bridge-build" -j1 -- -Csave-temps
cp "$out"/bridge-build/release/deps/storage_parallel-*.storage_parallel.*.rcgu.o "$out/bridge/"
