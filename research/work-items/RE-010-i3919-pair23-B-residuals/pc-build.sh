#!/bin/bash
# Build the new example in scratch with the old Pc packet's unmodified lockfile.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
p=research/work-items/RE-009-node115-abci-pc-stock-rmp
d=${1:?pass a fresh work directory}
mkdir "$d"
mkdir -p "$d/research/work-items/pc/examples"
ln -s "$PWD/src" "$d/src"
ln -s "$PWD/research/work-items/RE-002-i3929-sysroot-btree-fromiter-census" "$d/research/work-items/"
cp -R "$p"/{Cargo.toml,Cargo.lock,src,jem,types} "$d/research/work-items/pc/"
cp "$here/pc.rs" "$d/research/work-items/pc/examples/"
CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 cargo +1.95.0 build --offline --locked -j1 \
    --manifest-path "$d/research/work-items/pc/Cargo.toml" --example pc \
    --target-dir "$d/target"
