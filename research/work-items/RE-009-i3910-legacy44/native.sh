#!/usr/bin/env bash
# Offline. First argument is the existing checkpoint Cargo target directory.
# Invoke from a repository root. All writes go into a new scratch directory.
set -euo pipefail
test "$(uname -sm)" = "Linux x86_64"
packet=$(cd "$(dirname "$0")" && pwd)
native=$(realpath "$1")
out=$(realpath -m "$2")
crate=$(realpath "$3")
compiler=$(realpath "$packet/../RE-009-i3910-zstd43/build.sh")
echo "b310e074ab0f5fbc603705ca9662f9088dea98d1c6e812ac97c0a74cae6fee20  $compiler"|sha256sum --status -c -
mkdir "$out"
export TMPDIR="$out" CARGO_NET_OFFLINE=true LC_ALL=C
src="$PWD/src/node115-db/vendor"
r="$src/librocksdb-sys-0.11.0+8.1.1"
inc="$src/zstd-sys-2.2.0+zstd.1.6.0/zstd/lib"
b="$native/debug/build"
libraries=("$b"/librocksdb-sys-*/out/librocksdb.a "$b"/librocksdb-sys-*/out/libsnappy.a
           "$b"/libz-sys-*/out/lib/libz.a /usr/lib/x86_64-linux-gnu/libbz2.a "$b"/lz4-sys-*/out/liblz4.a)
zstd=("$b"/zstd-sys-*/out/libzstd.a)
rlib=("$native"/debug/deps/libzstd_sys-*.rlib)
test "$#" -eq 3
test "${#libraries[@]}" -eq 5
test "${#zstd[@]}" -eq 1
test "${#rlib[@]}" -eq 1
cd "$out"
{
  (cd "$packet"; sha256sum native.sh fixtures.py reference.cc blocks.cc ffi.rs cases.txt)
  bash "$compiler" "$crate" "$out/z156"
  (cd z156;sha256sum zstd/lib/{legacy/*,compress/zstd_compress.c} obj/{zstd_v0*,zstd_compress.c.o,zstd_decompress.c.o})
  sha256sum "${libraries[@]}" "$zstd" | sed 's,  .*/,  ,'
  echo "e13021f285d0aef118e92a4c0782075915b62c69f1923f3a7b2dd54d412a53a7  $zstd"|sha256sum --status -c -
  g++ --version | head -1
  rustc +1.95.0 -V
  python3 -B "$packet/fixtures.py" > inputs.txt
  sha256sum inputs.txt
  flags=(-std=c++17 -DNDEBUG=1 -O2 -ffunction-sections -fdata-sections -fPIC -m64 -msse2
     -I"$r/rocksdb/include" -I"$r/rocksdb" -I"$r/snappy" -I"$r"
     -I"$src/lz4-sys-1.11.1+lz4-1.10.0/liblz4/lib" -I"$src/libz-sys-1.1.33/src/zlib"
     -I"$src/bzip2-sys-0.1.13+1.0.8/bzip2-1.0.8"
     -DSNAPPY=1 -DLZ4=1 -DZSTD=1 -DZLIB=1 -DBZIP2=1 -DOS_LINUX
     -DROCKSDB_PLATFORM_POSIX -DROCKSDB_LIB_IO_POSIX -DROCKSDB_SUPPORT_THREAD_LOCAL)
  for v in 10506 10600;do
    if test "$v" = 10506;then header=z156/zstd/lib;lib=z156/libzstd.a;else header="$inc";lib="$zstd";fi
    g++ -std=c++17 -O2 -I"$header" "$packet/reference.cc" "$lib" -pthread -o codec
    ./codec < inputs.txt > "$v.txt"
    sha256sum "$v.txt"
    cmp "$packet/cases.txt" "$v.txt"
    g++ "${flags[@]}" -I"$header" -c "$packet/blocks.cc" -o test.o
    g++ "${flags[@]}" -I"$header" -c "$r/rocksdb/table/format.cc" -o format.o
    g++ test.o format.o "${libraries[@]}" "$lib" -lpthread -ldl -o blocks
    ./blocks < "$v.txt" > "$v-blocks.log"
    sha256sum "$v-blocks.log"
    tail -1 "$v-blocks.log"
  done
  rustc +1.95.0 --edition=2024 --extern zstd_sys="$rlib" -L dependency="$native/debug/deps" "$packet/ffi.rs" -o ffi
  ./ffi
} > native.log 2>&1
cat native.log
