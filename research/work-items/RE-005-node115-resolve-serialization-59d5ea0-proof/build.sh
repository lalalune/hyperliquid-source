#!/bin/bash
set -eu
p=$(dirname "$0")
out=$1
mkdir -p "$out"
flags=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie -Clto=thin -Ccodegen-units=${2:-16} --out-dir "$out")
rustc "${flags[@]}" --crate-type=rlib "$p/../RE-008-node115-consensus-bincode-decode-and-staking-byte-matches/bincode_fork.rs"
rustc "${flags[@]}" --emit=obj --extern bincode_fork="$out/libbincode_fork.rlib" "$p/header.rs"
