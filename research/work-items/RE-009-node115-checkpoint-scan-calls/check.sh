#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-checkpoint-scan-calls
target=${1:-$(mktemp -d "$PWD/work/scan-calls.XXXXXXXX")}
bash research/work-items/RE-009-node115-checkpoint-scan-errors/check.sh "$target"
python3 -B "$p/verify_calls.py"
