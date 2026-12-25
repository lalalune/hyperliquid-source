#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-i3910-rawdict44
m=research/work-items/RE-009-i3910-modern43
out=$(realpath "$1")
prior=$(realpath "$2")
export TMPDIR="$out" PYTHONDONTWRITEBYTECODE=1
for name in current original fallback; do
    ln -sfn "$prior/$name" "$out/$name"
done
mkdir -p "$out/strict"
ln -sfn "$out/current" "$out/strict/current"
ln -sfn "$out/driver" "$out/strict/driver"
ln -sfn "$out/fallback" "$out/strict/original"
python3 -B "$p/check.py" "$out" > "$out/dictionary.log" 2>&1
cmp "$p/dictionary.log" "$out/dictionary.log"
grep -E '^(dictionary required|encoded history|count )' "$out/dictionary.log"
python3 -B "$m/test.py" "$out" > "$out/post.log" 2>&1
rc=0
python3 -B "$m/more.py" "$out" > "$out/fast-initial.log" 2>&1 || rc=$?
test "$rc" = 1
python3 -B "$m/more.py" "$out/strict" > "$out/scalar-initial.log" 2>&1
for name in post fast-initial scalar-initial; do
    cmp "$m/$name.log" "$out/$name.log"
    grep '^count' "$out/$name.log"
done
python3 -B "$m/gaps.py" "$out" > "$out/gaps.tsv"
cmp "$m/gaps.tsv" "$out/gaps.tsv"
sha256sum "$out/gaps.tsv" | sed 's,  .*/,  ,'
