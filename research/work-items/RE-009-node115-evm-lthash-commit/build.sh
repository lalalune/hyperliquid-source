#!/usr/bin/env bash
# Usage: build.sh [variant.rs]  (run from the repository root or anywhere; paths are packet-relative)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
out=${TMPDIR:-/tmp}/re009-evm-lthash-commit
rm -rf "$out"; mkdir -p "$out"
cp -r "$here/harness/." "$out/"
if [ $# -ge 1 ]; then cp "$1" "$out/src/main.rs"; fi
(cd "$out" && CARGO_TARGET_DIR="$out.target" CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --locked -q 2>/dev/null)
python3 "$here/compare.py" "$out.target/release/hl_evm_commit_115" "$root/artifacts/node/115/hl-node"
