#!/usr/bin/env bash
# Rebuild in freshly-created scratch, then compare the source, links and cleanup contracts.
set -euo pipefail
p=research/work-items/RE-009-i3910-writer-match
d=${1:?work/name}
bash "$p/rebuild.sh" "$d"
for v in split reverse; do
    bash "$p/specialize.sh" "$d" "$v"
done
python3 -B "$p/place.py" "$d" "$d"
python3 -B "$p/traces.py" "$d/a" "$d"
python3 -B "$p/unwind.py" "$d" --objects "$d/a"
sha256sum "$d"/{prediction.json,comparison.json,instructions.tsv,traces.tsv,unwind.tsv}
