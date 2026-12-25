#!/bin/bash
set -eu
p=$(dirname "$0")
for i in a b; do
  out=work/i3921/equal-$i
  cargo +1.95.0 build --offline --locked --release --manifest-path src/node115-info-vault-summaries-select/l/Cargo.toml --target-dir "$out"
  rustc +1.95.0 --edition=2021 -O -C overflow-checks=on -C lto=thin -L dependency="$out/release/deps" --extern vault_summaries_select="$out/release/libvault_summaries_select.rlib" "$p/../builder-selection/batch.rs" -o "$out/batch"
  "$out/batch" >"$out/rows"
  python3 -B "$p/join.py" "$out/rows" >"$out/actual"
  cmp "$p/offline.log" "$out/actual"
done
