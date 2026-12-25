#!/bin/sh
# Build the probe and copy the post-ThinLTO objects of the wl library crate (which instantiates the drop glue) to $1 (codegen-units from $CGU, default 16).
set -eu
here=$(cd "$(dirname "$0")" && pwd); out=$1; t=$out/target
mkdir -p "$out/objects"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${CGU:-16} CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR=$t \
  cargo +1.95.0 build --release --offline --locked --manifest-path "$here/harness/Cargo.toml" > "$out/build.log" 2>&1
cp "$t"/release/deps/ethers_err_probe-*.wl-*.wl.*.rcgu.o.rcgu.o "$out/objects/"
ls "$out/objects" | wc -l
