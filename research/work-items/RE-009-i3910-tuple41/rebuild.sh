#!/usr/bin/env bash
# Linux x86-64, Rust 1.95.0 installed. Static libraries and ELF inputs are never executed.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir "${1:?new scratch directory}"
out=$(cd "$1" && pwd)
(cd "$here" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$here/inputs.sha256"
sha256sum -c "$here/vendor.sha256"
bash "$here/compile.sh" . "$out/first" controls | tee "$out/full.log"
bash "$here/compile.sh" . "$out/family" family | tee "$out/family.log"
for log in full family; do
  grep -E '^[a-f0-9]{64}  libdriver[.]a$' "$here/$log.log" >"$out/$log.expected"
  grep -E '^[a-f0-9]{64}  libdriver[.]a$' "$out/$log.log" | cmp "$out/$log.expected" -
done
python3 -B "$here/capture41.py" "$out/first" "$out/compiler.json" | cmp "$here/capture.log" -
python3 -B "$here/extra41.py" "$out/first" "$out/family" "$out/extra.json" | cmp "$here/extra.log" -
for name in compiler extra; do cmp "$here/$name.json" "$out/$name.json"; done
bash "$here/replay.sh" "$out/replay"
# This final audit consults #115. Its output does not enter either prediction.
python3 -B "$here/audit41.py" "$out/first" "$out/family" "$out/alternatives.json" | cmp "$here/audit.log" -
cmp "$here/alternatives.json" "$out/alternatives.json"
echo "Verified compiler inputs, eight archives and both post-comparison audits"
