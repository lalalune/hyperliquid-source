#!/bin/bash
# RE-001 #3929. Static ThinLTO compilation. Never execute either binary.
set -eu
base=research/work-items/RE-006-node115-orderbook-twap-writers
root=$1
for pass in first repeat; do
    for market in Perp Spot; do
        d=$root/$pass-$market
        mkdir -p "$d"
        cp -R "$base/harness" "$d/"
        h=$d/harness
        sed -i 's|../../RE-012-|../../../../research/work-items/RE-012-|g' "$h/Cargo.toml"
        case $market in
            Perp) omit=Spot ;;
            Spot) omit=Perp ;;
        esac
        sed -i -e 's/rmp_serde::encode::Error/serde_json::Error/g;s/rmp_serde::to_vec_named/serde_json::to_vec_pretty/g' \
            -e "/TwapOrder<$omit>/d" \
            -e '/^fn main()/a\    black_box(wide as fn(\&mut Vec<u64>,usize));' "$h/src/main.rs"
        echo 'fn wide(v:&mut Vec<u64>, extra:usize) { v.reserve(extra); }' >> "$h/src/main.rs"
        RUSTFLAGS='-C save-temps' cargo +1.95.0 rustc --release --offline --locked -j 4 \
            --target-dir "$d/target" --bin named --manifest-path "$h/Cargo.toml" -- \
            -Cmetadata=v12"$omit" -Cllvm-args=-inline-threshold=125
    done
done
