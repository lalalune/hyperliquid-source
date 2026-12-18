#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
base=research/work-items/RE-007-risk
for kind in spot-clearinghouse-drop settled-outcome-drop; do
    log=$(mktemp work/instance-replay.XXXXXXXX)
    bash "$base-$kind/run.sh" >"$log" 2>"$log.err"
    cmp "$base-$kind/offline.log" "$log"
    objects+=("$(head -1 "$log.err")")
done
printf '%s\n' "${objects[@]}" >&2
python3 -B "$p/verify.py" "${objects[@]}" "$@"
