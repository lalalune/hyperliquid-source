#!/bin/bash
set -eu
p=$(dirname "$0")
seed=research/work-items/RE-002-node115-deps-wave-content
for variant in full depth order raw split later early; do
    d=work/value-115/"${1:?new build name}-$variant"
    test ! -e "$d"
    mkdir -p "$d/src"
    cp -r "$seed"/{Cargo.toml,jem,u} "$d"
    cp "$p"/{lib,main}.rs "$d/src"
    cp "$p/probe.lock" "$d/Cargo.lock"
    cp research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs "$d/jem/lib.rs"
    sed -i 's@^path = .*@path = "lib.rs"@' "$d/jem/Cargo.toml"
    sed -i 's@node115-db/vendor/serde_json-1.0.157@global-constants/vendor/serde_json-1.0.152@;s/=1.0.157/=1.0.152/;s/"unbounded_depth"/"unbounded_depth", "preserve_order"/' "$d/Cargo.toml"
    n=1
    case $variant in
        depth) sed -i 's/"unbounded_depth", //' "$d/Cargo.toml" ;;
        order) sed -i 's/, "preserve_order"//' "$d/Cargo.toml"
               cp "$p/order.lock" "$d/Cargo.lock" ;;
        raw) sed -i 's/"raw_value", //' "$d/Cargo.toml" ;;
        split) n=2 ;;
        later) sed -i 's/1.0.152/1.0.154/g;s@global-constants/vendor/serde_json@node-runtime/vendor/serde_json@' "$d/Cargo.toml"
               cp "$p/later.lock" "$d/Cargo.lock" ;;
        early) cp "$p/early.lock" "$d/Cargo.lock" ;;
    esac
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$n RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=/src" \
        CARGO_TARGET_DIR="$PWD/$d/out" cargo +1.95.0 build -j5 --release --offline --locked --manifest-path "$d/Cargo.toml"
done
