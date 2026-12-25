#!/usr/bin/env bash
set -euo pipefail
out=$(realpath -m "$1")
shift
echo "Rust inspection link $(basename "$out") $*"
python3 -B "$PRIOR/open.py" "$REPO" "$out" evm home method
python3 -B graph.py "$REPO" "$out" "$@"
python3 -B consumers.py "$REPO" "$out" "$@"
d=$PWD/core/release/deps
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=2 -L "dependency=$out" -L "dependency=$d" -L "native=$PWD/native")
names=(node115_db core_cache hub_ownership tikv_jemallocator rocksdb librocksdb_sys)
for name in "${names[@]}"; do
    flags+=(--extern "$name=$(echo "$d"/lib"$name"-*.rlib)")
done
for loc in "$PWD"/core/release/build/*/out "$PWD"/deps/release/build/tikv-jemalloc-sys-*/out/build/lib; do
    flags+=(-L "native=$loc")
done
cd "$out"
if [[ " $* " == *" graph "* ]]; then
   rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Cllvm-args=-likely-branch-weight=8192 --crate-name evm_cache --crate-type rlib -Clinker-plugin-lto -L "dependency=$d" --extern "rocksdb=$(echo "$d"/librocksdb-*.rlib)" "$REPO"/research/work-items/RE-009-node115-evm-open/cache/cache.rs
   flags+=(--extern evm_cache=libevm_cache.rlib)
fi
rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -L "dependency=$d" --extern "global_constants=$(echo "$d"/libglobal_constants-*.rlib)" --crate-name storage_guards --crate-type rlib -Clinker-plugin-lto "$REPO"/research/work-items/RE-009-node115-db-shard-guards/home.rs
flags+=(--extern storage_guards=libstorage_guards.rlib)
if [[ " $* " == *" extalloc "* ]]; then
  rustc +1.95.0 "${flags[@]}" --crate-name heap --crate-type rlib -Clinker-plugin-lto heap.rs
  flags+=(--extern heap=libheap.rlib)
fi
rustc +1.95.0 "${flags[@]}" --crate-name core_open -Clto=thin -Csave-temps -Clink-arg=-Wl,--emit-relocs -Clink-arg=-Wl,--unresolved-symbols=ignore-all probe.rs
nm -S --defined-only core_open | grep -E 'OwnedHome.*(4open|5check)|check_db_home_core|io..error..Error.*31937|10dying_next17h4bb' | cut -c1-130
