#!/usr/bin/env bash
# Compile locally cached public zstd-sys's C codec without touching Cargo state.
set -euo pipefail
archive=$(realpath "$1")
dest=$(realpath -m "$2")
echo "38ff0f21cfee8f97d94cef41359e0c89aa6113028ab0291aa8ca0038995a95aa  $archive" |sha256sum --status -c -
mkdir "$dest"
cd "$dest"
export TMPDIR="$dest"
gcc --version | head -1
ar --version | head -1
tar xzf "$archive" --strip-components=1
sha256sum build.rs zstd/lib/{zstd.h,decompress/{zstd_decompress,zstd_ddict,zstd_decompress_block}.c,common/zstd_common.c,legacy/zstd_legacy.h}
mkdir obj
export LC_ALL=C
flags=(-O3 -ffunction-sections -fdata-sections -fPIC -m64 -Izstd/lib -Izstd/lib/common -Izstd/lib/legacy
 -w -fmerge-all-constants -fvisibility=hidden -DZSTD_LIB_DEPRECATED=0 -DXXH_PRIVATE_API=
 -DZSTDLIB_VISIBILITY= -DZDICTLIB_VISIBILITY= -DZSTDERRORLIB_VISIBILITY= -DZSTD_LEGACY_SUPPORT=1)
objects=()
for src in zstd/lib/{common,compress,decompress,dictBuilder,legacy}/*.c zstd/lib/decompress/huf_decompress_amd64.S;do
  if [[ "$src" == *xxhash* ]];then continue;fi
  obj="obj/$(basename "$src").o"
  gcc "${flags[@]}" -c "$src" -o "$obj"
  objects+=("$obj")
done
ar cqD libzstd.a "${objects[@]}"
ranlib -D libzstd.a
sha256sum libzstd.a
for sym in ZSTD_decompressMultiFrame ZSTD_decompress_usingDict ZSTD_decompressBegin_usingDict ZSTD_decodeFrameHeader ZSTD_getFrameHeader_advanced;do
    objcopy --dump-section ".text.$sym=$sym.bin" obj/zstd_decompress.c.o d.o
done
for sym in ZSTD_isError ZSTD_versionNumber;do
    objcopy --dump-section ".text.$sym=$sym.bin" obj/zstd_common.c.o d.o
done
objcopy --dump-section ".text.ZSTD_decompressBlock_internal=ZSTD_decompressBlock_internal.bin" obj/zstd_decompress_block.c.o d.o
wc -c ZSTD*.bin
sha256sum ZSTD*.bin
