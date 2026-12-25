#!/usr/bin/env bash
# Fresh Linux replay with the cached public zstd-sys archive and native Cargo target.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
root=$(realpath "$1")
crate=$(realpath "$2")
native=$(realpath "$3")
dest=$(realpath -m "$4")
common=$(realpath "${5:-$root/research/work-items/RE-009-i3910-dicttable44/reference.cc}")
previous=$(realpath "${6:-$root/research/work-items/RE-009-i3910-zstd43}")
mkdir "$dest"
cd "$dest"
export LC_ALL=C TMPDIR="$dest"
echo "b310e074ab0f5fbc603705ca9662f9088dea98d1c6e812ac97c0a74cae6fee20  $previous/build.sh" |sha256sum --status -c -
echo "feb6ddf21e60407ef404b325dfcfdd4323e14f50512c8150bb8a4f3d047bf442  $previous/objects43.py"|sha256sum --status -c -
bash "$previous/build.sh" "$crate" "$dest/z156" > codec.log
(cd z156 && sha256sum zstd/COPYING zstd/lib/dictBuilder/{zdict,cover,fastcover}.c \
  zstd/lib/{common/entropy_common,decompress/huf_decompress,compress/zstd_compress}.c) >>codec.log
python3 -B "$p/objects.py" "$dest" "$previous/objects43.py" >objects.json
g++ -std=c++17 -Wall -O2 -Iz156/zstd/lib "$p/codec.cc" z156/libzstd.a -o codec
./codec >events.log
bash "$p/native.sh" "$root" "$native" "$dest/z156" "$common" "$dest/ssts" >native.log
mv ssts/{trained,fixtures,negative}.txt .
mkdir control fallback
(cd fallback && RECHECK_FALLBACK=1 ../ssts/table) >fallback.log
cd control
if RECHECK_FLAT_COUNT=1 ../ssts/table >../counter.log 2>&1; then exit 1; else test "$?" = 2; fi
cd ..
tail -4 counter.log
test "$(tail -1 counter.log)" = "CDict writer"
sha256sum codec.log objects.json events.log native.log counter.log fallback.log *.bin *.tsv *.txt
