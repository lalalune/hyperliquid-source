#!/usr/bin/env bash
# Work exclusively on a private copy from the prior Rust binding build.
set -euo pipefail
out=$(realpath -m "$1")
shift
mkdir "$out"
d=$PWD/core/release/deps
p=$PWD/repro/research/work-items/RE-009-node115-core-open
src=$PWD/core/rocksdb-0.21.0
cp -R "$src" "$out/rocksdb"
file=$out/rocksdb/src/db.rs
test "$(sha256sum "$file" |cut -d' ' -f1)" = 0187dec90565d892f8b22e1d2960e00d70890d38c2188018cbe0f92d0c52473c
python3 -B - "$file" <<'PY'
import hashlib
from pathlib import Path
import sys

def annotate(path, edits, before, after):
    old = path.read_bytes()
    assert hashlib.sha256(old).hexdigest() == before
    for key, replacement in edits:
        assert old.count(key) == 1
        old = old.replace(key, replacement)
    assert hashlib.sha256(old).hexdigest() == after
    path.write_bytes(old)
    print(path.name, before, '->', after)

db = Path(sys.argv[1])
annotate(db, [
    (b'    pub fn open_cf<', b'    #[inline] pub fn open_cf<'),
    (b'    fn open_cf_descriptors_internal<', b'    #[inline] fn open_cf_descriptors_internal<'),
    (b'    #[inline(never)]\n    fn open_raw(', b'    #[inline]\n    fn open_raw('),
], '0187dec90565d892f8b22e1d2960e00d70890d38c2188018cbe0f92d0c52473c',
   '2da5834fc3f70c8521bb3a1f869f0e51f337faf63a46c3b78e54725b44f14382')
annotate(db.with_name("ffi_util.rs"), [
    (b'pub(crate) fn to_cpath<', b'#[inline] pub(crate) fn to_cpath<'),
], '7aafd66ba37f7e5cd073b4c9c798ea4158de0abee407242faa11dc2f8def6fa6',
   '3cd1db704f3218418aa9a462527227bc990f10bc5a159293aa8ec1d191f9d1cd')
PY
libcs=()
for f in "$d"/liblibc-*.rlib;do
    member=$(ar t "$f" |grep 'rcgu.o'|sed -n '1p')
    if ar p "$f" "$member"|file -|grep -q 'LLVM IR'; then libcs+=("$f"); fi
done
test "${#libcs[@]}" = 1
flags=(-Copt-level=3 -Coverflow-checks=yes -Clinker-plugin-lto --crate-type=rlib -L "dependency=$d")
cd "$out"
for flag in bzip2 default lz4 snappy zlib zstd; do features+=(--cfg "feature=\"$flag\""); done
rustc +1.95.0 --edition=2018 --crate-name=rocksdb "${flags[@]}" "${features[@]}" --cap-lints=allow --extern "libc=${libcs[0]}" --extern "librocksdb_sys=$(echo "$d"/liblibrocksdb_sys-*.rlib)" --remap-path-prefix="$out/rocksdb=./src/node115-db/vendor/rocksdb-0.21.0" "$out"/rocksdb/src/lib.rs
rustc +1.95.0 --edition=2024 --crate-name=core_cache "${flags[@]}" -Cllvm-args=-likely-branch-weight=8192 --extern "rocksdb=$out/librocksdb.rlib" "$p/cache/cache.rs"
