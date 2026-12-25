#!/usr/bin/env bash
# Run from a repository root that has the authenticated static ELF.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1 CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0
p="$(dirname "$0")"
out="${1:?supply a fresh scratch path}"
mkdir -p "$out/inputs"
python3 -B -c 'import sys,capstone;print(sys.version, "capstone", capstone.__version__)'
cp "$p/early.rs" "$out/inputs/types.rs"
cp "$p/outline.sh" "$p/build.sh" "$out/inputs/"
bash "$out/inputs/outline.sh" "$out/work" > "$out/outline.log"
bash "$out/inputs/build.sh" "$out/iter" > "$out/early.log"
cmp "$p/outline.log" "$out/outline.log"
cmp "$p/early.log" "$out/early.log"
python3 -B "$p/trials.py" "$out"
bash "$p/build.sh" "$out/final" | tee "$out/build.log"
cmp "$p/build.log" "$out/build.log"
python3 -B "$p/extract.py" "$out/final"
python3 -B "$p/forecast.py"
python3 -B "$p/verify.py" --propose "$out/replacements.json"
sha256sum "$out/replacements.json"
