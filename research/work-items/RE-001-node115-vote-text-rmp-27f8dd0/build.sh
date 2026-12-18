#!/usr/bin/env bash
set -eu
p=research/work-items/RE-001-foundation-optional-text-281be30
d=$1
mkdir -p "$d/coin"
cp "$p/build.sh" "$d/coin/"
sed '/^    run!(Text);/i\    let _ = black_box(L1Map::<Coin, Text>::deserialize(ContentDeserializer::<rmp_serde::decode::Error>::new(black_box(Content::Unit))));' "$p/rows.rs" >"$d/coin/rows.rs"
for n in 2 3; do bash "$d/coin/build.sh" "$d/$n"; done
