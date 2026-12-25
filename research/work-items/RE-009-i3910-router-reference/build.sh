#!/usr/bin/env bash
# From the reference revision's root. Compile an ordinary PIE. Never run it.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
mkdir "$1"
d=$(cd "$1" && pwd)
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export CARGO_TARGET_DIR="$d/target"
python3 -B "$p/project.py" "$d/layout"
rt="$d/layout/research/work-items/RE-009-node115-storage-shard-router-byte-matches"
wr="$d/layout/research/work-items/RE-009-node115-db-router-construction"
export RUSTFLAGS="-C save-temps --remap-path-prefix=$wr/base=base"
rustc -Vv
cargo -V
sha256sum "$p"/{build.sh,project.py,Cargo.lock}
(cd "$rt" && cargo build --offline --locked --release -j1)
exe="$CARGO_TARGET_DIR/release/shard-router"
stem=$(find "$CARGO_TARGET_DIR/release/deps" -name "shard_router-*" -type f -samefile "$exe")
test -n "$stem"
mkdir "$d/objects"
cp "$stem".*.rcgu.o "$d/objects/"
sha256sum "$exe"
