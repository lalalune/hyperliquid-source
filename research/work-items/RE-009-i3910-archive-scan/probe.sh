#!/usr/bin/env bash
# Build the Rust model probe offline (vendored path patches, --locked), run it on a fresh
# temporary RocksDB home, require its output to equal rust-scan.tsv, then run verify.py.
set -euo pipefail
a=research/work-items/RE-009-i3910-archive-scan
export CARGO_TARGET_DIR=${1:-$PWD/work/archive-scan-target}
cargo +1.95.0 fmt --manifest-path "$a/Cargo.toml" --check
cargo +1.95.0 build --offline --locked --release --manifest-path "$a/Cargo.toml"
home=$(mktemp -d "$PWD/work/archive-scan-home.XXXXXXXX")
trap 'rm -rf "$home"' EXIT
"$CARGO_TARGET_DIR/release/archive-scan" "$home/db" > "$home/rust-scan.tsv"
cmp "$home/rust-scan.tsv" "$a/rust-scan.tsv"
echo "probe output equals $a/rust-scan.tsv ($(grep -vc '^#' "$a/rust-scan.tsv") queries)"
python3 -B "$a/verify.py"
