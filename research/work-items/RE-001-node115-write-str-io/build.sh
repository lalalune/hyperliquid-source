#!/bin/bash
set -eu
p=$(dirname "$0")
mkdir -p "$1"
rustc +1.95.0 --crate-type lib --edition=2024 -O -Coverflow-checks=yes \
  -Cllvm-args=-inline-threshold=275 --emit=obj "$p/file.rs" -o "$1/file.o"
