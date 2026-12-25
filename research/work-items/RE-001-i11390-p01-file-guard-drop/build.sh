#!/usr/bin/env bash
# Build the guard probe on top of the RE-009 base::fu workspace. Usage: build.sh OUT_DIR (run from the repository root).
set -euo pipefail
here=research/work-items/RE-001-i11390-p01-file-guard-drop
ws=work/p01-file-guard/ws
rm -rf "$ws"; mkdir -p work/p01-file-guard
cp -R research/work-items/RE-009-node115-file-utils "$ws"
cp "$here/main.rs" "$ws/app/src/main.rs"
rustc +1.95.0 -V
bash "$ws/build.sh" "$1" >/dev/null 2>&1
