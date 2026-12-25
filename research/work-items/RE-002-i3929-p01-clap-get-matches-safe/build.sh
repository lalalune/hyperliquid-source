#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
dir=${1:?usage: build.sh NEW_DIRECTORY}
mkdir "$dir"
cp -r "$here/Cargo.toml" "$here/Cargo.lock" "$here/src" "$dir/"
cd "$dir"
RUSTFLAGS="-Csave-temps" CARGO_INCREMENTAL=0
export RUSTFLAGS CARGO_INCREMENTAL
cargo +1.95.0 build --release --locked > build.log 2>&1
tail -1 build.log
