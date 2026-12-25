#!/bin/bash
# build.sh OUT: offline ThinLTO build of the evm-bytes harness with field.patch. OUT/u8 holds the optimized objects.
set -euo pipefail
out=${1:?fresh directory under work}
root=$PWD; p=$root/$(dirname "$0"); mkdir "$out"; out=$(cd "$out" && pwd)
cp -r research/work-items/RE-001-i3912-evm-bytes-content-reader/harness "$out/harness"
patch -s -d "$out/harness" -p1 < "$p/field.patch"
# the copy lies elsewhere: make the relative dependency paths absolute
sed -i "s#\.\./\.\./\.\./\.\./src/#$root/src/#g" "$out/harness/Cargo.toml"
sed -i "s#\.\./\.\./\.\./RE-002#$root/research/work-items/RE-002#" "$out/harness/jem/Cargo.toml"
cd "$out/harness"
CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=8 CARGO_TARGET_DIR="$out/target" RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0" \
    cargo +1.95.0 build --release --offline --target x86_64-unknown-linux-gnu -j 4
mkdir "$out/u8"
mv "$out"/target/x86_64-unknown-linux-gnu/release/deps/requests-*.rcgu.o "$out/u8/"
rm -rf "$out/target"
