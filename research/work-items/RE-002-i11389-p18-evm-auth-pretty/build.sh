#!/usr/bin/env bash
# build.sh OUT MODE UNITS: build the harness of RE-002-node115-evm-wire-encoders unchanged (it already writes every wire record with
# serde_json::to_vec_pretty), with ThinLTO and UNITS codegen units for every crate (CARGO_PROFILE_RELEASE_CODEGEN_UNITS, as the
# rebuild.py of that packet does), and leave the objects of the harness crate in OUT/objects. MODE must be "all" (the only mode).
set -eu
here=$(cd "$(dirname "$0")" && pwd); items=$(dirname "$here"); root=$(cd "$items/../.." && pwd)
[ "$2" = all ] || exit 2
mkdir -p "$1"; out=$(cd "$1" && pwd); rm -rf "$out/src" "$out/objects" "$out/target"
cp -r "$items/RE-002-node115-evm-wire-encoders/harness" "$out/src"; cd "$out/src"
# the copy lives elsewhere, so its relative paths into the repository become absolute
sed -i "s|\"\(\.\./\)*src/|\"$root/src/|; s|\"\(\.\./\)*research/|\"$root/research/|" Cargo.toml
! grep -q "\"\.\./" Cargo.toml
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/target" RUSTFLAGS="-C save-temps" CARGO_PROFILE_RELEASE_CODEGEN_UNITS="$3" \
    cargo +1.95.0 build --release --offline --locked -j4
mkdir "$out/objects"; mv "$out"/target/release/deps/*evm_wire_encoders-*.rcgu.o "$out/objects/"
rm -rf "$out/target"
