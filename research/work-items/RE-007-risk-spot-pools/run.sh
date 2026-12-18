#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
rustc +1.95.0 -Vv
for b in a b;do bash "$p/build.sh" "work/pools-$b";done
python3 -B "$p/check.py" work/pools-a work/pools-b "$@"
python3 -B "$p/unwind.py" work/pools-a work/pools-b
