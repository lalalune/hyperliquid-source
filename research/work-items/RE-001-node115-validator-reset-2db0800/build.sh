#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-validator-reset-2db0800
v=research/work-items/RE-001-node115-alt-vote-maps
out=$1
mkdir -p "$out"
if [ "$#" = 1 ]; then
    b="$out/cargo"
    RUSTFLAGS=-Csymbol-mangling-version=v0 cargo +1.95.0 build --locked --offline --release \
        --target x86_64-unknown-linux-gnu --manifest-path "$v/Cargo.toml" --lib --target-dir "$b" -j4
else
    b=$2
fi
deps="$b/x86_64-unknown-linux-gnu/release/deps"
sed -e "s|#\[path = .*|#[path = \"$PWD/$v/../RE-001-node115-alt-vote-ordering/src/action.rs\"]|" \
    -e "s|^mod l1_map;|#[path = \"$PWD/$v/src/l1_map.rs\"] mod l1_map;|" \
    -e '/^pub fn keep() {/a\    black_box(reset_votes as *const ());' "$v/src/lib.rs" > "$out/lib.rs"
cat "$p/reset.rs" >> "$out/lib.rs"
flags=(+1.95.0 --edition=2024 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes
       -Csymbol-mangling-version=v0 -L "dependency=$deps" -L "dependency=$b/release/deps" -Csave-temps)
for crate in base_types tikv_jemallocator; do
    files=("$deps"/lib"$crate"-*.rlib)
    test "${#files[@]}" = 1
    flags+=(--extern "$crate=${files[0]}")
done
rustc "${flags[@]}" --crate-name=vote_maps --crate-type=rlib --out-dir "$out" -Ccodegen-units=4 "$out/lib.rs"
rustc "${flags[@]}" --crate-name=vote_maps_probe --crate-type=bin --out-dir "$out" \
    --extern "vote_maps=$out/libvote_maps.rlib" -Ccodegen-units=4 -Clto=thin "$v"/src/bin/*.rs
