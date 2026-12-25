#!/usr/bin/env bash
# From the repository root. All compiled products are local synthetic probes.
set -euo pipefail
export LC_ALL=C RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true
test "$(uname -sm)" = "Linux x86_64"
p=$(realpath "$(dirname "$0")")
native=$(realpath "$1")
crate=$(realpath "$2")
out=$(realpath -m "$3")
mkdir "$out"
export TMPDIR="$out"
src="$PWD/src/node115-db/vendor"
r="$src/librocksdb-sys-0.11.0+8.1.1"
leaf=src/node115-db/src/block_reader/block_contents/lz4.rs
codec=src/node115-block-handle-codec/src/lib.rs
gcc --version | head -1
g++ --version | head -1
rustc +1.95.0 -vV
sha256sum "$leaf" "$codec"
(cd "$p"; sha256sum reference.cc probe.rs lz4.patch)
(cd "$r/rocksdb"; sha256sum util/compression.h util/coding.cc table/format.h)
echo "91310cf63635e90b101d6f13a0dc93f079cf8d501d07ca4e17a96266426823db  $leaf" | sha256sum --status -c -
cp "$leaf" "$out/current.rs"
cp "$p/probe.rs" "$out/probe.rs"
patch -s -R --fuzz=0 -o "$out/prior.rs" "$out/current.rs" < "$p/lz4.patch"
(cd "$out"; echo '63c1258de47e6d926ff3729eca8ecdcfd056c8fa3643c66c1522315c400f4b2a  prior.rs' | sha256sum -c -)
rustc +1.95.0 --edition=2021 -O --crate-type=rlib --crate-name node115_block_handle_codec \
    "$codec" -o "$out/libhandle.rlib"
cd "$out"
rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes -Dwarnings probe.rs \
    --extern node115_block_handle_codec=libhandle.rlib -o rust
echo "57d27b317e207b10f69f5e75494119e391a96f48861ae870d1da6edac98ca900  $crate" | sha256sum --status -c -
tar xzf "$crate" lz4-sys-1.9.4/liblz4/lib
lz=lz4-sys-1.9.4/liblz4/lib
sha256sum "$lz"/lz4{,hc}.{h,c}
for file in lz4 lz4hc;do
    gcc -O3 -fPIC -ffunction-sections -fdata-sections -c "$lz/$file.c" -o "$file.o"
done
flags=(-std=c++17 -DNDEBUG=1 -O2 -msse2 -I"$r/rocksdb/include" -I"$r/rocksdb" -I"$r/snappy" -I"$r"
 -I"$lz" -I"$src/zstd-sys-2.2.0+zstd.1.6.0/zstd/lib"
 -I"$src/libz-sys-1.1.33/src/zlib" -I"$src/bzip2-sys-0.1.13+1.0.8/bzip2-1.0.8"
 -DSNAPPY=1 -DLZ4=1 -DZSTD=1 -DZLIB=1 -DBZIP2=1 -DOS_LINUX
 -DROCKSDB_PLATFORM_POSIX -DROCKSDB_LIB_IO_POSIX -DROCKSDB_SUPPORT_THREAD_LOCAL)
g++ "${flags[@]}" -c "$p/reference.cc" -o reference.o
b="$native/debug/build"
libs=("$b"/librocksdb-sys-*/out/librocksdb.a "$b"/librocksdb-sys-*/out/libsnappy.a
      "$b"/zstd-sys-*/out/libzstd.a /usr/lib/x86_64-linux-gnu/libbz2.a "$b"/libz-sys-*/out/lib/libz.a)
current=("$b"/lz4-sys-*/out/liblz4.a)
test "${#libs[@]}" = 5 && test "${#current[@]}" = 1
sha256sum "${libs[@]}" "${current[@]}" |sed 's,  .*/,  ,'
for name in pinned current; do
    if test "$name" = pinned; then objects=(lz4.o lz4hc.o);else objects=("${current[@]}");fi
    g++ -Wl,--wrap=LZ4_setStreamDecode -Wl,--wrap=LZ4_decompress_safe_continue \
        reference.o "${libs[@]}" "${objects[@]}" -lpthread -ldl -o "$name"
    "./$name" generate > "$name.streams"
    sha256sum "$name.streams"
done
