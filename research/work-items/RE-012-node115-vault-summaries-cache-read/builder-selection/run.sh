#!/bin/bash
set -eu
d=research/work-items/RE-012-node115-vault-summaries-cache-read/builder-selection
for i in a b; do
  deps=work/i3921/$i/release/deps
  rustc +1.95.0 --edition=2021 -O -C overflow-checks=on -C lto=thin -L dependency="$deps" --extern vault_summaries_select=$(echo "$deps"/libvault_summaries_select-*.rlib) "$d/batch.rs" -o work/i3921/batch-$i
  work/i3921/batch-$i >work/i3921/batches-$i
  python3 "$d/compare_batch.py" work/i3921/batches-$i >work/i3921/batch-log-$i
  cmp "$d/offline.log" work/i3921/batch-log-$i
done
cmp work/i3921/batches-a work/i3921/batches-b
