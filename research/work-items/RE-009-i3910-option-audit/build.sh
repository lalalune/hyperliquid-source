#!/usr/bin/env bash
# From the repository root. Use a fresh output directory under work/.
set -euo pipefail
test "$(uname -sm)" = "Linux x86_64"
packet=research/work-items/RE-009-i3910-option-audit
probe=research/work-items/RE-009-i3910-marker-reference
p="$PWD/$packet"
v="$PWD/src/node115-db/vendor"
out=${1:?new scratch output}
mkdir "$out"
out=$(cd "$out" && pwd)
export TMPDIR="$out" CARGO_HOME="$out/home" CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0 CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 RAYON_NUM_THREADS=1
unset ROCKSDB_LIB_DIR ROCKSDB_STATIC SNAPPY_LIB_DIR SNAPPY_STATIC JEMALLOC_OVERRIDE RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
g++ --version | head -1
rustc +1.95.0 -vV
cargo +1.95.0 -V
(
    cd "$v/librocksdb-sys-0.11.0+8.1.1"
    flags=(-O3 -ffunction-sections -fdata-sections -fPIC -m64 -w -DNDEBUG=1
           -std=c++17 -msse2 -Irocksdb/include/ -Irocksdb/ -Irocksdb/third-party/gtest-1.8.1/fused-src/ -Isnappy/
           -I"$v/lz4-sys-1.11.1+lz4-1.10.0/liblz4/lib" -I"$v/zstd-sys-2.2.0+zstd.1.6.0/zstd/lib"
           -I"$v/libz-sys-1.1.33/src/zlib" -I"$v/bzip2-sys-0.1.13+1.0.8/bzip2-1.0.8" -I.
           -DSNAPPY=1 -DLZ4=1 -DZSTD=1 -DZLIB=1 -DBZIP2=1 -DOS_LINUX
           -DROCKSDB_PLATFORM_POSIX -DROCKSDB_LIB_IO_POSIX -DROCKSDB_SUPPORT_THREAD_LOCAL)
    sha256sum rocksdb/{options/options.cc,options/cf_options.h,db/column_family.cc,db/compaction/compaction_picker.cc,db/db_impl/db_impl_open.cc,include/rocksdb/{options.h,advanced_options.h,compression_type.h},db/c.cc,utilities/checkpoint/checkpoint_impl.{cc,h}}
    g++ "${flags[@]}" -c "$p/layout.cc" -o "$out/layout.o"
    g++ "${flags[@]}" -c rocksdb/options/options.cc -o "$out/options.o"
    g++ "${flags[@]}" -USNAPPY -c rocksdb/options/options.cc -o "$out/no-snappy.o"
    cd "$out"
    sha256sum layout.o options.o no-snappy.o
)
sha256sum "$probe"/{Cargo.toml,Cargo.lock} src/node115-db/rocksdb-checkpoint/{Cargo.toml,Cargo.lock,lib.rs,owned.rs} \
    src/node115-db/vendor/rocksdb-0.21.0/src/{checkpoint.rs,ffi_util.rs}
native=${NATIVE_DIR:-"$out/native"}
if [[ -z "${NATIVE_DIR:-}" ]]; then
    CARGO_TARGET_DIR="$native" CARGO_PROFILE_DEV_DEBUG=0 cargo +1.95.0 build --offline --locked -j1 \
       --manifest-path src/node115-db/rocksdb-checkpoint/Cargo.toml --lib > "$out/native.log" 2>&1 ||
       { tail -50 "$out/native.log"; exit 1; }
fi
native=$(cd "$native" && pwd)
libs=("$native"/debug/build/librocksdb-sys-*/out/librocksdb.a)
test "${#libs[@]}" -eq 1
lib=$(dirname "${libs[0]}")
(cd "$lib" && sha256sum librocksdb.a libsnappy.a)
export ROCKSDB_LIB_DIR="$lib" SNAPPY_LIB_DIR="$lib" ROCKSDB_STATIC=1 SNAPPY_STATIC=1
CARGO_TARGET_DIR="$out/target" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --locked --offline -j1 --release --manifest-path "$probe/Cargo.toml" > "$out/rust.log" 2>&1 ||
    { tail -50 "$out/rust.log"; exit 1; }
tail -1 "$out/rust.log"
