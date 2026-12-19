#!/usr/bin/env bash
set -eu
here=$(cd "$(dirname "$0")" && pwd)
base=research/work-items/RE-011-evm-wire-json-5b61290
cat "$base/checks.rs" "$here/checks.rs" > "$1/combined.rs"
sed 's|"$here/checks.rs"|"$1/combined.rs"|' "$base/test.sh" > "$1/combined.sh"
bash "$1/combined.sh" "$1"
