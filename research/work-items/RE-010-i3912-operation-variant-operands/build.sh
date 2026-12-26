#!/bin/bash
# build.sh OUT: compile the probe of names.py with 2, 4, 8 and 32 codegen units and write what capture.py reads from the objects to
# OUT/uN.json.gz. Nothing is linked or run; the objects are deleted after each build.
# The second path prefix gives the unmodified vendored serde the directory that the panic Locations of node #115 name.
# Needs rustc 1.95.0 with the x86_64-unknown-linux-gnu library; offline.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd); root=$(cd "$p" && git rev-parse --show-toplevel); out=$1; t=x86_64-unknown-linux-gnu; src=${CARGO_TARGET_DIR:?}/names
rm -rf "$src"; python3 -B "$p/names.py" "$src"; rustc +1.95.0 -V
export CARGO_INCREMENTAL=0
for n in ${UNITS:-4 2 8 32}; do
  [ ! -e "$out/u$n.json.gz" ] || continue
  export OBJECTS=$CARGO_TARGET_DIR/objects; rm -rf "$OBJECTS"; mkdir -p "$OBJECTS"
  RUSTFLAGS="-C linker=$p/keep.sh --remap-path-prefix=$root=/src --remap-path-prefix=$root/src/node-runtime/vendor/serde-1.0.229=/home/ubuntu/hl/code_Mainnet/z_vendor/serde" \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$n cargo +1.95.0 build --release --offline --locked --target $t --manifest-path "$src/Cargo.toml"
  python3 -B "$p/capture.py" "$OBJECTS" "u$n" "$out"
  rm -rf "$OBJECTS" "${CARGO_TARGET_DIR:?}/$t" "$CARGO_TARGET_DIR/release"
done
rm -rf "$src"
