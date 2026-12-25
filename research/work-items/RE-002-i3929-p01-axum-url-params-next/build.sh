#!/bin/sh
# Build the probe with axum 0.6.20 and matchit 0.7.3 as the path crates code_Mainnet/z_vendor/axum and z_vendor/matchit,
# its directory remapped to the #115 build root so panic Locations carry the same path.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
dir=${1:?usage: build.sh NEW_DIRECTORY}
mkdir "$dir"; dir=$(cd "$dir" && pwd)
mkdir -p "$dir/fetch/src" "$dir/code_Mainnet/z_vendor" "$dir/code_Mainnet/probe"
printf '[package]
name = "fetch"
version = "0.0.0"
edition = "2021"
[dependencies]
axum = { version = "=0.6.20", default-features = false }
matchit = "=0.7.3"
' > "$dir/fetch/Cargo.toml"
: > "$dir/fetch/src/lib.rs"
for c in axum matchit; do
  src=$(cd "$dir/fetch" && cargo +1.95.0 metadata --format-version 1 2>/dev/null | python3 -c 'import json,sys; c=sys.argv[1]; print([p for p in json.load(sys.stdin)["packages"] if p["name"]==c][0]["manifest_path"].rsplit("/",1)[0])' $c)
  cp -r "$src" "$dir/code_Mainnet/z_vendor/$c"
  rm -f "$dir/code_Mainnet/z_vendor/$c/.cargo-ok" "$dir/code_Mainnet/z_vendor/$c/.cargo_vcs_info.json"
done
cp -r "$here/Cargo.toml" "$here/Cargo.lock" "$here/src" "$dir/code_Mainnet/probe/"
cd "$dir/code_Mainnet/probe"
RUSTFLAGS="-Csave-temps --remap-path-prefix=$dir/code_Mainnet=/home/ubuntu/hl/code_Mainnet" CARGO_INCREMENTAL=0
export RUSTFLAGS CARGO_INCREMENTAL
cargo +1.95.0 build --release --locked > build.log 2>&1
tail -1 build.log
