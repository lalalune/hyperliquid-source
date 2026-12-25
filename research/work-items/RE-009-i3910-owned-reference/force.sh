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
for opt in "$@"; do
    case "$opt" in
        cf) sed -i 's/^    pub fn open_cf</    #[inline(always)] pub fn open_cf</' "$file";;
        internal) sed -i 's/^    fn open_cf_descriptors_internal</    #[inline(always)] fn open_cf_descriptors_internal</' "$file";;
        *) exit 1;;
    esac
done
sha256sum "$file"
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
