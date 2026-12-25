#!/usr/bin/env bash
set -euo pipefail
out=$(realpath -m "$1")
n=$2
shift 2
echo "Inspection link $(basename "$out") $n units $*"
python3 -B "$PRIOR/open.py" "$REPO" "$out" evm home method
python3 -B consumers.py "$REPO" "$out" extalloc share "$@"
d=$PWD/core/release/deps
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units="$n" -L "dependency=$out" -L "dependency=$d" -L "native=$PWD/native")
r=$PWD/rawhint
flags+=(-L "dependency=$r" --extern "rocksdb=$r/librocksdb.rlib" --extern "core_cache=$r/libcore_cache.rlib")
names=(node115_db hub_ownership tikv_jemallocator librocksdb_sys)
for name in "${names[@]}"; do
    flags+=(--extern "$name=$(echo "$d"/lib"$name"-*.rlib)")
done
for loc in "$PWD"/core/release/build/*/out "$PWD"/deps/release/build/tikv-jemalloc-sys-*/out/build/lib; do
    flags+=(-L "native=$loc")
done
cd "$out"
rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -L "dependency=$d" --extern "global_constants=$(echo "$d"/libglobal_constants-*.rlib)" --crate-name storage_guards --crate-type rlib -Clinker-plugin-lto "$REPO"/research/work-items/RE-009-node115-db-shard-guards/home.rs
flags+=(--extern storage_guards=libstorage_guards.rlib)
rustc +1.95.0 "${flags[@]}" --crate-name heap --crate-type rlib -Clinker-plugin-lto heap.rs
flags+=(--extern heap=libheap.rlib)
if [[ " $* " == *" retain "* ]]; then
    # Discover the monomorph solely from the unoptimized compiler unit.
    # The bitcode in discover/ never goes into the final link.
    ld=$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin
    mkdir discover
    rustc +1.95.0 "${flags[@]}" --crate-name core_open -Clto=thin -Csave-temps \
        --emit=llvm-bc -Cno-prepopulate-passes --out-dir discover probe.rs
    mapfile -t boundary < <("$ld"/llvm-nm -j --defined-only discover/core_open.core_open.*.rcgu.no-opt.bc | grep '8open_raw17h')
    [[ "${#boundary[@]}" == 1 ]]
    printf 'LLVM open_raw boundary %s\n' "${boundary[0]}"
    flags+=("-Cllvm-args=-force-attribute=${boundary[0]}:noinline")
fi
rustc +1.95.0 "${flags[@]}" --crate-name core_open -Clto=thin -Csave-temps -Clink-arg=-Wl,--emit-relocs -Clink-arg=-Wl,--unresolved-symbols=ignore-all probe.rs
nm -S --defined-only core_open | grep -E '8open_raw17h|OwnedHome.*(4open|5check)|check_db_home_core|io..error..Error.*31937|10dying_next17h4bb' | cut -c1-130
