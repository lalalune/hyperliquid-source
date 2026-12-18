#!/usr/bin/env bash
set -euo pipefail
out="$PWD/work/$1"
mkdir "$out"
base=research/work-items/RE-001-node115-foundation-small-map-json-wave3
(cd "$base" && sha256sum -c --quiet MANIFEST.sha256)
export CARGO_BUILD_JOBS=4 CARGO_INCREMENTAL=0
for v in 152 154; do
    dir="$out/v$v"
    mkdir "$dir"
    cp -r "$base"/{Cargo.toml,Cargo.lock,models.rs,src,pairs,small_map} "$dir/"
    vendor=node-runtime
    if [[ $v == 152 ]]; then vendor=global-constants; fi
    sed -i "s|../../../src/|$PWD/src/|g; s|node-runtime/vendor/serde_json-|$vendor/vendor/serde_json-|g; s/1\.0\.154/1.0.$v/g" \
        "$dir/Cargo.toml" "$dir/Cargo.lock" "$dir/small_map/Cargo.toml"
    json="$PWD/src/$vendor/vendor/serde_json-1.0.$v"
    export RUSTFLAGS="-Csymbol-mangling-version=v0 --remap-path-prefix=$json=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
    cargo +1.95.0 rustc --offline --locked --release --quiet --manifest-path "$dir/Cargo.toml" \
        --bin json_small_map_w3 --features drop_by_reference --target-dir "$dir/out" \
        -- -Csave-temps -Clinker=true
done
