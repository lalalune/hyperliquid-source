#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-checkpoint-parent
t=${1:-$(mktemp -d "$PWD/work/parent.XXXXXXXX")}
export CARGO_TARGET_DIR="$t" RUSTFLAGS="-C save-temps"
cargo +1.95.0 rustc --offline --release --locked --manifest-path "$p/Cargo.toml" --bin parent -- \
    -Ccodegen-units=1 -Cllvm-args=-two-entry-phi-node-folding-threshold=0
bin=$(realpath "$t/release/parent")
sha256sum "$bin"
dir=$(mktemp -d "$t/check.XXXXXXXX")
(cd "$dir" && HOME="$PWD" "$bin")
python3 -B "$p/verify_parent.py" "$bin"
