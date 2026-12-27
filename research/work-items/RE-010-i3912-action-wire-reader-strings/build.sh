#!/usr/bin/env bash
# Compile the deployment reader with the #115 enum spelling in an isolated scratch copy.
set -euo pipefail
out=${1:?new directory under work}
mkdir "$out"
p=$out/probe
mkdir "$p"
src=research/work-items/RE-002-node115-deps-wave-deployments
cp -r "$src"/{src,Cargo.toml,Cargo.lock,jem,u} "$p/"
ln -s "$PWD/research/work-items/RE-002-i3929-sysroot-btree-fromiter-census" "$out/"
case ${2:-type} in
    type) sed -i 's/PerpDeployAction/Hip3DeployAction/g' "$p/src/"{lib,perp}.rs ;;
    attribute) sed -i '/^pub enum PerpDeployAction/i #[serde(rename = "Hip3DeployAction")]' "$p/src/perp.rs" ;;
    original) ;;
    *) exit 2 ;;
esac
RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=2 \
    CARGO_TARGET_DIR="$PWD/$out/target" cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml"
python3 -B "$(dirname "$0")/strings.py" --objects "$out/target/release/deps"
