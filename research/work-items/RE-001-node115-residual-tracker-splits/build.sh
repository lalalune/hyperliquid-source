#!/bin/bash
set -eu
source_dir=research/work-items/RE-011-i3917-bridge-fde-wave7/bridge_w7_harness
mkdir "$1"
for words in 6 4; do
  dir="$1/row$words"
  cp -R "$source_dir" "$dir"
  sed -i "/^struct Entry40 {/a\\    extra: [u64; $words]," "$dir/main_stub/src/bin/w7_split.rs"
  opts=(-j2 --offline --locked --manifest-path "$dir/Cargo.toml" --target-dir "$1/target")
  cargo +1.95.0 test "${opts[@]}" -p base_stub
  cargo +1.95.0 rustc "${opts[@]}" --release -p main_stub --bin w7_split -- -Ccodegen-units=16 -Cllvm-args=-inline-threshold=225 -Cllvm-args=-import-instr-limit=72 -Csave-temps
  mkdir "$dir/objects"
  cp "$1"/target/release/deps/w7_split-*.w7_split.*.rcgu.o "$dir/objects"
done
