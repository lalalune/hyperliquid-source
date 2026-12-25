#!/bin/bash
# Negative control: the same probe with ruint 1.21.1 (whose Ord tests the borrow before equality).
# Copies the packet to OUT/src, pins ruint 1.21.1, builds once, and prints the Root::split_off sizes.
# Usage: negative.sh OUT (a fresh directory)
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "$1")
if [ -e "$out" ]; then echo "$out exists; pass a fresh OUT" >&2; exit 1; fi
mkdir -p "$out/src/app/src"
cp "$p/Cargo.toml" "$p/Cargo.lock" "$out/src/"; cp "$p/app/src/main.rs" "$out/src/app/src/"
sed "s/=1.20.0/=1.21.1/" "$p/app/Cargo.toml" > "$out/src/app/Cargo.toml"
cargo +1.95.0 update -q -p ruint --precise 1.21.1 --manifest-path "$out/src/Cargo.toml"
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$out/t cargo +1.95.0 build -q --release --locked --manifest-path "$out/src/Cargo.toml" 2>/dev/null
echo "ruint $(grep -A1 "name = \"ruint\"" "$out/src/Cargo.lock" | sed -n "s/version = //p")"
nm -S "$out/t/release/app" | grep "5split178_.*9split_off17h" | awk "{print strtonum(\"0x\" \$2)}" | sort -n | tr "\n" " "; echo "(bytes; node 115 copies are 2507)"
