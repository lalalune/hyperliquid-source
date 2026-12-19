#!/bin/bash
set -eu
p=$(dirname "$0")
seed=research/work-items/RE-002-node115-deps-wave-content
for variant in copied cloned negative previous; do
    dir=work/seq-115/"${1:?new build name}-$variant"
    test ! -e "$dir"
    mkdir -p "$dir/src"
    cp -r "$seed"/{Cargo.toml,Cargo.lock,u,jem} "$dir"
    cp "$p"/{lib,main}.rs "$dir/src"
    cp research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs "$dir/jem/lib.rs"
    sed -i 's@^path = .*@path = "lib.rs"@' "$dir/jem/Cargo.toml"
    case $variant in
        previous)
            sed -i -E 's@node-runtime/vendor/(serde|serde_core|serde_derive)-1.0.229@node115-db/vendor/\1-1.0.228@g;s/=1.0.229/=1.0.228/' "$dir/Cargo.toml"
            cargo +1.95.0 update --offline --manifest-path "$dir/Cargo.toml" -p serde ;;
        cloned) sed -i 's/Copied/Cloned/g' "$dir/src/lib.rs" ;;
        negative) sed -i '/black_box(.*Visitor::visit_u8/d; /use serde::de::Visitor;/d' "$dir/src/lib.rs" ;;
    esac
    RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=/src" CARGO_TARGET_DIR="$PWD/$dir/out" \
        cargo +1.95.0 build -j5 --release --offline --locked --manifest-path "$dir/Cargo.toml"
done
