#!/usr/bin/env bash
# build.sh OUT [CRATE VERSION]: build the harness in OUT, optionally with one dependency pinned to another release (control).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir "$1"; out=$(cd "$1" && pwd)
cp -R "$here/harness/." "$out/"
cd "$out"
if [ $# = 3 ]; then
    sed -i "s/^$2 = \"=[^\"]*\"/$2 = \"=$3\"/" Cargo.toml
    cargo +1.95.0 update --offline -p "$2" --precise "$3"
fi
RUSTFLAGS="-Csave-temps" CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --locked --offline -j4
