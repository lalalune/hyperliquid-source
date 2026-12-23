#!/bin/bash
set -eu
d=$(dirname "$0")
out=$1
h=research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census/harness/hb16
mkdir -p "$out/h"/{bin,lib}_hb16/src
cp "$h"/Cargo.{toml,lock} "$out/h/"
for c in bin_hb16 lib_hb16; do cp "$h/$c/Cargo.toml" "$out/h/$c/"; done
cp "$h/bin_hb16/src/main.rs" "$out/h/bin_hb16/src/"
cat "$d/../info-api-role-put/lib.rs" "$d/drop.rs" > "$out/h/lib_hb16/src/lib.rs"
sed -n '/^pub fn ext0/,$p' "$h/lib_hb16/src/lib.rs" >> "$out/h/lib_hb16/src/lib.rs"
src=$(cargo +1.95.0 metadata --offline --locked --format-version 1 --manifest-path "$out/h/Cargo.toml" | python3 -c 'import json,sys,pathlib; print(next(pathlib.Path(p["manifest_path"]).parent.parent for p in json.load(sys.stdin)["packages"] if p["name"]=="hashbrown" and p["version"]=="0.16.1"))')
RUSTFLAGS="-C save-temps --remap-path-prefix=$src=/home/ubuntu/hl/code_Mainnet/z_vendor" cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$out/h/Cargo.toml" --target-dir "$out/target" -j 3 -p hl_w21_ihb_bin_hb16
