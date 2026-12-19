#!/bin/bash
set -eu
p=research/work-items/RE-008-alt-vote-trackers
export CARGO_TARGET_DIR="$(realpath -m "$1")"
cd "$p/harness"
vendor=/home/ubuntu/hl/code_Mainnet/z_vendor
rmp=$(cargo +1.95.0 metadata --offline --locked --format-version 1 | python3 -c 'import json,sys,pathlib; p,=[x for x in json.load(sys.stdin)["packages"] if x["name"]=="rmp-serde" and x["version"]=="1.3.0"];print(pathlib.Path(p["manifest_path"]).parent)')
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix=$rmp=$vendor/rmp-serde"
cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu -j2
