#!/usr/bin/env bash
# Run at the checkout root, with a static #115 artifact. No executable build required.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
export PYTHONDONTWRITEBYTECODE=1
sha256sum -c "$p/BUILD.sha256" > /dev/null
sha256sum -c "$p/INPUTS.sha256" > /dev/null
python3 -B "$p/forecast.py" | diff -u "$p/forecast.log" -
python3 -B "$p/anchors.py" | diff -u "$p/anchors.log" -
echo "prediction and partitioned anchor checks passed"
python3 -B "$p/compare.py"
python3 -B "$p/negative.py"
python3 -B "$p/proposal.py" --check
python3 -B "$p/owner.py"
python3 -B "$p/receivers.py"
python3 -B "$p/observed.py"
(cd "$p" && sha256sum -c MANIFEST.sha256 > /dev/null)
echo "offline replay passed"
