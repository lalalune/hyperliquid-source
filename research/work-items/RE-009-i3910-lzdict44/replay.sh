#!/usr/bin/env bash
# Offline Linux replay, from the repository root.
set -euo pipefail
p=$(realpath "$(dirname "$0")")
out=$(realpath -m "$3")
export PYTHONDONTWRITEBYTECODE=1
sha256sum -c "$p/inputs.sha256"
python3 -B -c 'import sys,capstone;print(sys.version, "capstone", capstone.__version__)'
python3 -B "$p/verify.py"
bash "$p/build.sh" "$1" "$2" "$out" 2>&1 | tee "$out.log"
python3 -B "$p/cases.py" "$out" | tee "$out/cases.log"
for z in observations.tsv pinned.raw rust.raw cases.log;do
    cmp "$out/$z" "$p/$z"
done
cmp "$out/pinned.raw" "$out/current.raw"
echo 'PASS two linked native decoders and Rust, no first-pass output changed'
python3 -B "$p/object.py" "$out/lz4.o" | tee "$out/object.log"
cmp "$out/object.log" "$p/object.log"
