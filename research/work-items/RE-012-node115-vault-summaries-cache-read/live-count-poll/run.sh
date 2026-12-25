#!/bin/bash
set -eu
p=$(dirname "$0")
bash "$p/../count-return/run.sh"
for i in a b; do
  python3 "$p/live.py" work/i3921/count-$i/rows >work/i3921/count-$i/poll
  cmp "$p/offline.log" work/i3921/count-$i/poll
done
