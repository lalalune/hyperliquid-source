#!/usr/bin/env bash
# From repository root. The capture comparison imports the local verifier
# and Capstone but opens only compiler outputs, never the comparison image.
set -euo pipefail
p=research/work-items/RE-009-i3910-rayleaf42
out=$(realpath -m "${1:?choose an unused scratch directory}")
mkdir "$out"
bash "$p/deps.sh" "$out/deps" >"$out/deps.log" 2>&1
bash "$p/build.sh" "$out/deps" "$out/units" >"$out/build.log" 2>&1
bash "$p/lto.sh" "$out/deps" "$out/full" >"$out/lto.log" 2>&1
python3 -B "$p/capture.py" "$out/units" "$out/full"
for name in build lto; do
  if cmp -s "$p/$name.log" "$out/$name.log"; then
    echo "$name.log includes identical full object hashes"
  else
    echo "NOTE full $name.log differs. Inspect toolchain, paths and local dependencies."
  fi
done
