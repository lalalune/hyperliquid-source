#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
out=work/i3918-a
mkdir -p "$out"
cargo +1.95.0 build --offline --locked -j2 --manifest-path src/evm/Cargo.toml --target-dir "$out"
rustc +1.95.0 --edition 2021 "$p/log.rs" -L dependency="$out/debug/deps" --extern evm="$out/debug/libevm.rlib" -o "$out/log"
python3 -B "$p/check.py" "$out/log"
