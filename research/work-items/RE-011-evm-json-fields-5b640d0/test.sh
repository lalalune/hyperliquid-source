#!/usr/bin/env bash
set -eu
packet=$(cd "$(dirname "$0")" && pwd)
base=research/work-items/RE-011-evm-compact-5b63c30
cp "$base/test.sh" "$1/test.sh"
cat "$base/checks.rs" "$packet/checks.rs" > "$1/checks.rs"
bash "$1/test.sh" "$1"
