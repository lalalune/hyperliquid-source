#!/bin/bash
set -eu
d=research/work-items/RE-012-node115-vault-summaries-cache-read/parent-tree-read
for i in a b; do
  deps=work/i3921/$i/release/deps
  rustc +1.95.0 --edition=2021 -O -C overflow-checks=on -C lto=thin -L dependency="$deps" --extern vault_summaries_select=$(echo "$deps"/libvault_summaries_select-*.rlib) "$d/observe.rs" -o work/i3921/tree-$i
  work/i3921/tree-$i >work/i3921/trees-$i
  python3 "$d/replay.py" work/i3921/trees-$i >work/i3921/tree-log-$i
  cmp "$d/offline.log" work/i3921/tree-log-$i
done
cmp work/i3921/trees-a work/i3921/trees-b
