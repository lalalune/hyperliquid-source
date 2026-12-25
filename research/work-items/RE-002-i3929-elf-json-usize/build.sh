#!/usr/bin/env bash
set -eu
p=research/work-items/RE-011-i3922-evm-rpc-json-from-str
[[ "$1" =~ ^[a-zA-Z0-9_-]+$ ]]
d="$PWD/work/$1"
mkdir "$d"
mkdir "$d/src"
cp "$p"/Cargo.{toml,lock} "$d/"
cp "$(dirname "$0")/probe.rs" "$d/src/main.rs"
src=$(cargo +1.95.0 metadata --locked --offline --manifest-path "$d/Cargo.toml" --format-version 1 | python3 -c 'import json,sys,pathlib; p, = [v for v in json.load(sys.stdin)["packages"] if v["name"] == "serde_json" and v["version"] == "1.0.152"]; print(pathlib.Path(p["manifest_path"]).parent)')
export RUSTFLAGS="-Csymbol-mangling-version=v0 --remap-path-prefix=$src=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
CARGO_INCREMENTAL=0 cargo +1.95.0 rustc --offline --locked --release -j2 --manifest-path "$d/Cargo.toml" --target-dir "$d/out" -- -Clink-arg=-Wl,--emit-relocs
