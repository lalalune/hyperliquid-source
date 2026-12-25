#!/usr/bin/env bash
# RE-009 #3910: rebuild the CheckedArchiveRow drop glue from src/node115-db/archive-block
# (rustc/cargo 1.95.0, --offline --locked, vendored path patches only) and compare it with #115 0x18a49a0 and 0x2781840.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
p=research/work-items/RE-009-i3910-archive-row-drop
out=${1:-$PWD/work/i3910-row-rel}
RUSTFLAGS="-C link-arg=-Wl,--emit-relocs" CARGO_TARGET_DIR="$out" \
    cargo +1.95.0 build -q --offline --locked --release --manifest-path "$p/Cargo.toml"
sha256sum "$out/release/archive-row-drop"
python3 -B "$p/match.py" --elf "$out/release/archive-row-drop"
