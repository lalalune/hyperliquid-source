#!/bin/bash
set -eu
p=$(dirname "$0")
seed=research/work-items/RE-002-node115-deps-wave-content
for variant in full few depth; do
    d=work/request-115/"${1:?new build name}-$variant"
    test ! -e "$d"
    mkdir -p "$d/src"
    cp -r "$seed"/{Cargo.toml,jem,u} "$d"
    cp "$p"/{lib,main}.rs "$d/src"
    cp "$p/probe.lock" "$d/Cargo.lock"
    cp research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs "$d/jem/lib.rs"
    sed -i 's@^path = .*@path = "lib.rs"@' "$d/jem/Cargo.toml"
    sed -i 's@node115-db/vendor/serde_json-1.0.157@global-constants/vendor/serde_json-1.0.152@;s/=1.0.157/=1.0.152/;s/"unbounded_depth"/"unbounded_depth", "preserve_order"/' "$d/Cargo.toml"
    sed -i '/^\[dependencies\]/a jsonrpsee-types = "=0.26.1"' "$d/Cargo.toml"
    n=8
    case $variant in
        few) n=4 ;;
        depth) sed -i 's/"unbounded_depth", //' "$d/Cargo.toml" ;;
    esac
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$n RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=/src" \
        CARGO_TARGET_DIR="$PWD/$d/out" cargo +1.95.0 build -j5 --release --offline --locked --manifest-path "$d/Cargo.toml"
done
