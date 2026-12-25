#!/usr/bin/env bash
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
q=research/work-items/RE-009-i3910-router-reference
folder=${1:?work/fresh}
mode=${2:-journal}
mkdir -p "$folder"
out=$(cd "$folder" && pwd)
d="$out/layout"
python3 -B "$q/project.py" "$d"
python3 -B "$p/router.py" "$d" "$mode"
rt="$d/research/work-items/RE-009-node115-storage-shard-router-byte-matches"
wr="$d/research/work-items/RE-009-node115-db-router-construction"
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="${ROUTER_TARGET:-$out/target}"
export RUSTFLAGS="-C save-temps --remap-path-prefix=$wr/base=base"
(cd "$rt" && cargo build --offline --locked --release -j1)
exe="$CARGO_TARGET_DIR/release/shard-router"
stem=$(find "$CARGO_TARGET_DIR/release/deps" -name "shard_router-*" -type f -samefile "$exe")
test -n "$stem"
mkdir "$out/objects"
cp "$stem".*.rcgu.o "$out/objects/"
cp "$exe" "$out/router"
sha256sum "$out/router"
