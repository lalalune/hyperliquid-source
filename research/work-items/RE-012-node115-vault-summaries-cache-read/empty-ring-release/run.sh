#!/bin/bash
set -eu
p=$(dirname "$0")
for i in a b; do
  out=work/i3921/count-$i
  cargo +1.95.0 build --manifest-path src/info-api/Cargo.toml --lib --release --offline --locked --target-dir "$out"
  rustc +1.95.0 --edition=2021 -O -L dependency="$out/release/deps" --extern info_api="$out/release/libinfo_api.rlib" "$p/../empty-refresh/empty.rs" -o "$out/zero"
  "$out/zero" > "$out/zero.rows"
  python3 -B "$p/replay.py" "$out/zero.rows" > "$out/zero.log"
  cmp "$p/offline.log" "$out/zero.log"
done
