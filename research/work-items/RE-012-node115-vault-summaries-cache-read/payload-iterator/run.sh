#!/bin/bash
set -eu
p=research/work-items/RE-012-node115-vault-summaries-cache-read/payload-iterator
for i in a b; do
  deps=work/i3921/$i/release/deps
  rustc +1.95.0 --edition=2021 -O -C overflow-checks=on -C lto=thin -L dependency="$deps" --extern vault_summaries_select=$(echo "$deps"/libvault_summaries_select-*.rlib) "$p/../collector-boundaries/observe.rs" -o work/i3921/observe-$i
  work/i3921/observe-$i >work/i3921/handoff-$i
  cmp work/i3921/handoff-$i "$p/../collector-boundaries/rust.txt"
  python3 "$p/handoff.py" work/i3921/handoff-$i >work/i3921/payload-$i
  cmp "$p/offline.log" work/i3921/payload-$i
done
