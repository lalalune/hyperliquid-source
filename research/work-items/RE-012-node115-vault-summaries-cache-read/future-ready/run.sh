#!/bin/bash
set -eu
p=research/work-items/RE-012-node115-vault-summaries-cache-read/future-ready
bash "$p/../builder-selection/run.sh"
for i in a b; do
  python3 "$p/ready.py" work/i3921/batches-$i >work/i3921/ready-$i
  cmp "$p/offline.log" work/i3921/ready-$i
done
