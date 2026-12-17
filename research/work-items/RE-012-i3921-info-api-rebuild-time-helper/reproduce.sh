#!/usr/bin/env bash
set -euo pipefail
packet=research/work-items/RE-012-i3921-info-api-rebuild-time-helper
out=work/worker42/time-replay
python3 -B "$packet/replay.py" "$out"
for f in linked.bin comparison.json observations.txt; do cmp "$packet/$f" "$out/$f"; done
(cd "$packet" && sha256sum -c MANIFEST.sha256)
