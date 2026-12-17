#!/usr/bin/env bash
# From repository root. The link driver and captured executable are never run.
set -euo pipefail
here=$(dirname "$0")
dest="work/${1:?fresh build name}"
test ! -e "$dest"
rustc +1.95.0 -V
CARGO_TARGET_DIR="$PWD/$dest" RUSTFLAGS="-Csave-temps -Awarnings" \
  cargo +1.95.0 build --offline --locked -q -j4 --target x86_64-unknown-linux-gnu \
    --release --manifest-path "$here/harness/Cargo.toml"
python3 -B "$here/census.py" "$dest/x86_64-unknown-linux-gnu/release/deps" "${@:2}"
python3 -B "$here/running.py" "$dest/x86_64-unknown-linux-gnu/release/deps" "${@:2}"
