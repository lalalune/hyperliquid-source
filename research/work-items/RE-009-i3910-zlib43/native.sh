#!/usr/bin/env bash
# Offline only. Build from the repo's licensed RocksDB sources and pinned Cargo archive.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
native=$(realpath "$1")
out=$(realpath -m "$2")
crate=$(realpath "$3")
test "$(uname -sm)" = "Linux x86_64"
mkdir "$out"
export TMPDIR="$out"
src="$PWD/src/node115-db/vendor"
r="$src/librocksdb-sys-0.11.0+8.1.1"
ref="$PWD/research/work-items/RE-009-i3910-blocks41/reference.cc"
flags=(-std=c++17 -DNDEBUG=1 -O3 -ffunction-sections -fdata-sections -fPIC -m64 -msse2
 -I"$r/rocksdb/include" -I"$r/rocksdb" -I"$r/snappy" -I"$r" -I"$out"
 -I"$src/lz4-sys-1.11.1+lz4-1.10.0/liblz4/lib" -I"$src/zstd-sys-2.2.0+zstd.1.6.0/zstd/lib"
 -I"$out/libz-sys-1.1.22/src/zlib" -I"$src/bzip2-sys-0.1.13+1.0.8/bzip2-1.0.8"
 -DSNAPPY=1 -DLZ4=1 -DZSTD=1 -DZLIB=1 -DBZIP2=1 -DOS_LINUX
 -DROCKSDB_PLATFORM_POSIX -DROCKSDB_LIB_IO_POSIX -DROCKSDB_SUPPORT_THREAD_LOCAL)
gcc --version | head -1
g++ --version | head -1
(cd "$p" && sha256sum reference.cc native.sh)
(cd "$src" && sha256sum librocksdb-sys-*/rocksdb/{util/compression.h,include/rocksdb/{compression_type.h,status.h},table/{format.h,format.cc,block_fetcher.cc}})
echo "8b70e7a7df205e92a1a4cd9aaae7898dac0aa555503cc0a649494d0d60e7651d  $crate" | sha256sum -c --status
sha256sum "$crate" "$ref" | sed 's,  .*/,  ,'
cd "$out"
tar -xzf "$crate" libz-sys-1.1.22/src/zlib libz-sys-1.1.22/build.rs
(cd libz-sys-1.1.22 && sha256sum build.rs src/zlib/{inflate.c,zlib.h,zutil.c})
build="$native/debug/build"
libs=("$build"/librocksdb-sys-*/out/librocksdb.a "$build"/librocksdb-sys-*/out/libsnappy.a
 "$build"/zstd-sys-*/out/libzstd.a /usr/lib/x86_64-linux-gnu/libbz2.a "$build"/lz4-sys-*/out/liblz4.a)
test "${#libs[@]}" -eq 5
sha256sum "${libs[@]}" | sed 's,  .*/,  ,'
# Recreate the release objects of libz-sys 1.1.22, then vary Z_SOLO alone.
for mode in solo hosted; do
  mkdir "$mode"
  (
    cd libz-sys-1.1.22
    objects=()
    options=()
    if test "$mode" = solo; then options=(-DZ_SOLO); fi
    for unit in adler32 compress crc32 deflate infback inffast inflate inftrees trees uncompr zutil; do
      obj="../$mode/b9b191b8e1a44c35-$unit.o"
      gcc -O3 -ffunction-sections -fdata-sections -fPIC -m64 -I src/zlib -w -fvisibility=hidden \
        "${options[@]}" -DSTDC -D_LARGEFILE64_SOURCE -D_POSIX_SOURCE -o "$obj" -c "src/zlib/$unit.c"
      objects+=("$obj")
    done
    ar cqD "../$mode/libz.a" "${objects[@]}"
    ranlib -D "../$mode/libz.a"
  )
  objcopy --dump-section ".text.inflateInit2_=$mode/initializer.bin" "$mode/"*-inflate.o tmp.o
  sha256sum "$mode"/{libz.a,initializer.bin}
done
echo "f0e5c97539d8776688bdd5a76ce94343d039145320c9c27cff0299cd3befbf8a  solo/libz.a" |sha256sum -c -
echo "41285ee802cc5fbbc177474d9f6cab7267179b8296f038fdfdb426a416cec458  solo/initializer.bin" |sha256sum -c -
# Compile the real UncompressBlockData and UncompressSerializedBlock entry points against 1.3.1.
g++ "${flags[@]}" -c "$r/rocksdb/table/format.cc" -o format.o
for func in UncompressBlockData UncompressSerializedBlock; do
  symbol=$(nm -S format.o | awk -v f="$func" '$3=="T" && index($4,f) {print $4}')
  objcopy --dump-section ".text.$symbol=$func.bin" format.o tmp.o
done
echo "f8b94b6f17fb929fb4921b6c2a9d9aad2625a0430f97c5229015364a4f5dae6d  UncompressBlockData.bin" |sha256sum -c -
echo "c3ae9fb016594f18c6861a62ac4bf2a54153e7c5ac5aa92f4185bc961fc12833  UncompressSerializedBlock.bin" |sha256sum -c -
sha256sum Uncompress*.bin
sed '/^static bool decode(/,$d
 /table.format_version = version;/a\  table.enable_index_compression = allow_index;
' "$ref" > fixture.inc
for variant in native trace; do
  wrap=()
  extra=()
  if test "$variant" = trace; then
    wrap=(-Wl,--wrap=inflateInit2_,--wrap=inflate,--wrap=inflateSetDictionary,--wrap=inflateEnd)
    extra=(-DTRACE)
  fi
  g++ "${flags[@]}" "${extra[@]}" -c "$p/reference.cc" -o reference.o
  for mode in hosted solo; do
    exe="$mode/$variant"
    g++ -s -Wl,--gc-sections "${wrap[@]}" -o "$exe" reference.o format.o "${libs[@]}" "$mode/libz.a" -lpthread -ldl
    if test "$mode-$variant" = hosted-native; then
      "$exe" generate fixtures > expected.txt
    fi
    "$exe" "$mode" fixtures > "$mode/$variant.txt"
    if test "$variant" = trace; then
      sed -E '/^verified ABI/d; s/ init=[0-9]+ inflate=[0-9]+ dict=[0-9]+ end=[0-9]+$//' "$mode/trace.txt" | cmp - "$mode/native.txt"
    fi
  done
done
sha256sum expected.txt {hosted,solo}/{native,trace}.txt
echo "Synthetic SSTs and direct probes agree with and without tracing"
