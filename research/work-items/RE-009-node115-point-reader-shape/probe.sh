#!/usr/bin/env bash
# Compiler probe for the #115 block point reader 0x2698f40 (no captured binary is run).
# Builds the archive-admission probe (current model, point-shape.patch, the two key-owner variants,
# then point-match.patch, which reproduces the target body after relocation placement)
# and compares the rebuilt BlockReader::point with the target body. MIT.
set -euo pipefail
p=research/work-items/RE-009-node115-point-reader-shape
a=research/work-items/RE-009-node115-archive-admission
out=${1:-$(mktemp -d "$PWD/work/point115.XXXXXXXX")}
mkdir -p "$out/lib"
rm -f "$out/lib/librocksdb.a" "$out/lib/libsnappy.a"
ar rcs "$out/lib/librocksdb.a"
ar rcs "$out/lib/libsnappy.a"
export ROCKSDB_LIB_DIR="$out/lib" SNAPPY_LIB_DIR="$out/lib" ROCKSDB_STATIC=1 SNAPPY_STATIC=1
export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
cp "$a/Cargo.lock" "$out/Cargo.lock.orig"
restore() {
    for x in keys-type keys-impl-module; do
        git apply -R --check "$p/$x.patch" 2>/dev/null && git apply -R "$p/$x.patch"
    done
    git apply -R --check "$p/point-shape.patch" 2>/dev/null && git apply -R "$p/point-shape.patch"
    git apply -R --check "$p/point-match.patch" 2>/dev/null && git apply -R "$p/point-match.patch"
    cp "$out/Cargo.lock.orig" "$a/Cargo.lock"
}
trap restore EXIT
build() {
    CARGO_TARGET_DIR="$out/$1" cargo +1.95.0 build --offline --release --manifest-path "$a/Cargo.toml" >"$out/build-$1.log" 2>&1 || true
    python3 -B "$p/compare.py" "$out/$1/release/deps" "$1"
}
rustc +1.95.0 --version
build baseline
git apply "$p/point-shape.patch"
build patched
for x in keys-type keys-impl-module; do
    git apply "$p/$x.patch"
    build "$x"
    git apply -R "$p/$x.patch"
done
git apply -R "$p/point-shape.patch"
git apply "$p/point-match.patch"
build point-match
python3 -B "$p/match.py" --object "$out/point-match/release/deps"
