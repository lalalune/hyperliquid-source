#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
p=$q/../signer-sort-allocation
sha256sum "$p/replay.sh"
for units in 16 4; do
    echo "probe units $units"
    script=$(mktemp work/short.XXXXXX)
    sed -e "s|^p=.*|p=$p|" -e "s/units=16 /units=$units /" "$p/replay.sh" >"$script"
    bash "$script" "$q/frame.py"
done
