#!/usr/bin/env bash
# Run at repository root with the directory for one clean build under work/.
set -euo pipefail
packet=$(dirname "$0")
out="work/${1:?supply a fresh build directory name}"
test ! -e "$out"
rustc +1.95.0 -V
CARGO_TARGET_DIR="$PWD/$out" RUSTFLAGS="-Csave-temps -Awarnings" \
    cargo +1.95.0 build --offline --locked -q -j4 --target x86_64-unknown-linux-gnu \
    --release --manifest-path "$packet/harness/Cargo.toml"
python3 -B "$packet/compare.py" "$out/x86_64-unknown-linux-gnu/release/deps" >"$out/report.json"
cmp "$packet/comparison.json" "$out/report.json"
sha256sum "$out/report.json" | cut -d' ' -f1
