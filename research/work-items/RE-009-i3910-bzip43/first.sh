#!/usr/bin/env bash
# Reconstruct the initial failing source *only in a fresh, private directory*.
set -euo pipefail
root=$PWD
lib=$(realpath "$1")
tmp=$(realpath -m "$2")
p=research/work-items/RE-009-i3910-bzip43
a=src/node115-db/src/block_reader/block_contents/bzip2.rs
b=src/node115-block-handle-codec/src/lib.rs
mkdir "$tmp"
mkdir -p "$tmp/$p" "$tmp/$(dirname "$a")" "$tmp/$(dirname "$b")"
cp "$b" "$tmp/$b"
cp "$p"/{check.sh,expected.txt,harness.rs} "$tmp/$p/"
patch -s -R -o "$tmp/$a" "$a" < "$p/first.patch"
patch -s -R -o "$tmp/$p/vectors.py" "$p/vectors.py" < "$p/first-vectors.patch"
cd "$tmp"
echo "85b836a519e4fa46f095cf4b35bbf448a0e124dd1bfffb1271c23be5d5a1d729  $p/vectors.py" | sha256sum -c -
echo "b6e8bebe42fbbe4425f2cafee7e09e62f884c54faf2eb2054662df576cc33db4  $a" | sha256sum -c -
if bash "$p/check.sh" "$lib" scratch > first.log 2>&1; then
    echo "unexpected success"
    exit 1
fi
grep -F "AssertionError: ('accepted mutation'" first.log | grep -F "'invalid'"
cmp <(tail -1 first.log) <(tail -1 "$root/$p/first.log")
echo "Original unused-table rejection reproduced"
