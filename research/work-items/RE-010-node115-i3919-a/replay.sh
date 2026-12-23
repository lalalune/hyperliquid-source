#!/bin/bash
set -eu
p=$(dirname "$0")
out=work/i3919-a
cargo +1.95.0 build -q -j2 --locked --offline --manifest-path src/node115-assets/Cargo.toml --target-dir "$out"
rustc +1.95.0 --edition=2024 -O "$p/row.rs" -L dependency="$out/debug/deps" --extern node115_assets="$out/debug/libnode115_assets.rlib" -o "$out/row"
python3 -B "$p/compare.py" "$out/row" > "$out/result.log"
diff -u "$p/offline.log" "$out/result.log"
