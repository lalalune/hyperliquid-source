#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-archive-task-ownership
t=${1:-$(mktemp -d "$PWD/work/worker.XXXXXXXX")}
bash research/work-items/RE-009-node115-archive-joins/check.sh "$t"
python3 -B "$p/verify_task.py" "$t/release/block-join"
