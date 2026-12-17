#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-checkpoint-set-debug
out=${1:-$(mktemp -d "$PWD/work/scan-debug.XXXXXXXX")}
bash "$p/build.sh" "$out"
python3 -B "$p/verify_debug.py" "$out"
