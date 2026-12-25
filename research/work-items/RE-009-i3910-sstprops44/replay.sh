#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-i3910-sstprops44
out=$(realpath -m "$1")
mkdir "$out"
export TMPDIR="$out" PYTHONDONTWRITEBYTECODE=1
bash "$p/native.sh" "$out" "$2" >"$out/native.log" 2>&1
bash "$p/reader.sh" "$out" >"$out/reader.log" 2>&1
python3 -B "$p/cases.py" >"$out/cases.txt"
(
    cd "$out"
    sha256sum cases.txt
    ./reference <cases.txt >native-results.log
    ulimit -v 32768
    printf 'Reader virtual memory limit KiB %s\n' "$(ulimit -v)"
    ./reader <cases.txt >rust-results.log
    sha256sum native-results.log rust-results.log
)
python3 -B "$p/results.py" "$out"
for name in native-results rust-results; do cmp "$out/$name.log" "$p/$name.log"; done
