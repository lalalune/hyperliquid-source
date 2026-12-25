#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
p=$(dirname "$q")/tier-duplicate-order
mkdir -p work/i3908
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
bash "$p/build.sh" >work/i3908/parents.log
cmp "$p/result.log" work/i3908/parents.log
head -4 work/i3908/parents.log
readelf --version | head -1
python3 -B "$q/compare_calls.py"
