#!/bin/bash
# Rebuild each recorded source variant and print its comparison numbers (extract.py --analyze).
# Usage: sweep.sh OUT_DIR
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
for v in "$packet"/variants/*.rs; do
    bin=$("$packet/build.sh" "$1" "$v" | tail -1)
    echo "== $(basename "$v")"
    python3 "$packet/extract.py" --analyze "$bin"
done
