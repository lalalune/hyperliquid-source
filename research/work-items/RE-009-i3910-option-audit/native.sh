#!/usr/bin/env bash
# Run only our fixture against a fresh private synthetic home.
set -euo pipefail
p=research/work-items/RE-009-i3910-option-audit
out=$(cd "${1:?output of build.sh}" && pwd)
d=${NATIVE_DIR:-"$out/native"}/debug/deps
export TMPDIR="$out"
g++ -std=c++17 -O1 -I src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/include \
    -c "$p/observe.cc" -o "$out/observe.o"
args=()
for name in node115_db node115_rocksdb_checkpoint rocksdb; do
    libs=("$d"/lib"$name"-*.rlib)
    test "${#libs[@]}" -eq 1
    args+=(--extern "$name=${libs[0]}")
done
for name in rocksdb_open rocksdb_open_column_families rocksdb_cache_create_lru \
    rocksdb_block_based_options_set_block_size rocksdb_checkpoint_object_create \
    rocksdb_checkpoint_object_destroy rocksdb_checkpoint_create free _ZdlPvm; do
    args+=(-C "link-arg=-Wl,--wrap=$name")
done
rustc +1.95.0 --edition=2024 -L "dependency=$d" "${args[@]}" "$p/native.rs" \
    -C "link-arg=$out/observe.o" -C link-arg=-lstdc++ -o "$out/offline"
home=$(mktemp -d "$out/run.XXXXXXXX")
HOME="$home" timeout 120 "$out/offline" "$home" 2>&1 | tee "$out/native-test.log"
cmp "$p/native.log" "$out/native-test.log"
