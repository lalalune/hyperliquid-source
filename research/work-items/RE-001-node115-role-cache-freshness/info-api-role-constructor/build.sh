#!/bin/bash
set -eu
d=$(dirname "$0")
h=research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census/harness/hb16
out=$1
mkdir -p "$out/h"/{bin_hb16,lib_hb16}/src
cp "$h"/Cargo.{toml,lock} "$out/h/"
for c in bin_hb16 lib_hb16; do cp "$h/$c/Cargo.toml" "$out/h/$c/"; done
cat "$d/../info-api-role-put/lib.rs" "$d/new.rs" > "$out/h/lib_hb16/src/lib.rs"
sed "s/Cache::unbounded()/create(black_box(std::num::NonZeroUsize::new(128).unwrap()))/" "$d/../info-api-role-put/main.rs" > "$out/h/bin_hb16/src/main.rs"
if [ "${2:-std}" = std ]; then
    echo 'foldhash = { version = "=0.2.0", features = ["std"] }' >> "$out/h/lib_hb16/Cargo.toml"
    sed -i '/^name = "hl_w21_ihb_lib_hb16"$/,/^]/s/^ "hashbrown",/ "foldhash",\n "hashbrown",/' "$out/h/Cargo.lock"
fi
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$out/h/Cargo.toml" --target-dir "$out/target" -j 3 -p hl_w21_ihb_bin_hb16
