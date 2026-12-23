#!/bin/bash
set -eu
p=$(dirname "$0")
bash "$p/build.sh"
for i in a b; do
  python3 "$p/count.py" work/i3921/count-$i/rows >work/i3921/count-$i/log
  cmp "$p/offline.log" work/i3921/count-$i/log
done
for spec in '29b8740 29b875f' '2a42649 2a42655' '2a42695 2a426ac' '2a42809 2a4285c' '2a428a5 2a428b0' '2a428d0 2a428e2' '2a42919 2a4292d' '2a4295f 2a42971'; do
  set -- $spec
  objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done | sed 's/ <.*//;s/[[:space:]]*$//' | cmp - "$p/return.txt"
