#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
dir=${1:?usage: build.sh NEW_DIRECTORY}
mkdir "$dir"
cp -r "$here/Cargo.toml" "$here/Cargo.lock" "$here/src" "$here/up" "$dir/"
cd "$dir"
if [ -n "${PATCH:-}" ]; then sh -c "$PATCH"; fi
cargo +1.95.0 vendor --locked z_vendor > vendor.log 2>&1
mkdir .cargo
printf '[source.crates-io]\nreplace-with = "v"\n[source.v]\ndirectory = "z_vendor"\n' > .cargo/config.toml
RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps --remap-path-prefix=src/bin/..= --remap-path-prefix=$dir=/home/ubuntu/hl/code_Mainnet"
export RUSTFLAGS
cargo +1.95.0 build --release --offline --locked > build.log 2>&1
tail -1 build.log
