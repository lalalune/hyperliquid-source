#!/bin/bash
set -eu
p=$(dirname "$0")
mkdir -p "$1"
rustc +1.95.0 -O --edition=2024 --crate-type lib "$p/round.rs" --emit=obj,link --out-dir "$1"
rustc +1.95.0 -O --edition=2024 --crate-type lib "$p/pair.rs" --extern round="$1/libround.rlib" --emit=obj --out-dir "$1"
