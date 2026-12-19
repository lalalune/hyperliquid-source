#!/bin/bash
set -eu
p=$(dirname "$0")
seed=research/work-items/RE-002-node115-deps-wave-content
base=work/map-clone-115/${1:?fresh build name}
test ! -e "$base"
d=$base
mkdir -p "$d/src"
cp -r "$seed"/{Cargo.toml,jem,u} "$d"
cp research/work-items/RE-002-json-value-features/lib.rs "$d/src/"
cp "$p/main.rs" "$d/src/"
cp research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs "$d/jem/lib.rs"
sed -i 's@^path = .*@path = "lib.rs"@' "$d/jem/Cargo.toml"
sed -i 's@node115-db/vendor/serde_json-1.0.157@global-constants/vendor/serde_json-1.0.152@;s/=1.0.157/=1.0.152/;s/"unbounded_depth"/"unbounded_depth", "preserve_order"/' "$d/Cargo.toml"
export RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=/src --remap-path-prefix=$HOME/.cargo=/cargo"
export CARGO_TARGET_DIR="$PWD/$d/out"
for mode in probe negative later; do
    cp "$p/$mode.lock" "$d/Cargo.lock"
    source=reserve/vendor/indexmap-2.7.1
    if [[ $mode == later ]]; then source=release/vendor/indexmap-2.10.0; fi
    sed -i '/^indexmap = /d' "$d/Cargo.toml"
    echo "indexmap = { path = \"../../../src/node115-risk-spot-hold-$source\" }" >>"$d/Cargo.toml"
    cargo +1.95.0 build -j5 --release --offline --locked --manifest-path "$d/Cargo.toml"
    key=$(find "$d/out/release/deps" -samefile "$d/out/release/content")
    mkdir "$d/$mode"
    cp "$key".*.rcgu.o "$d/$mode/"
done
