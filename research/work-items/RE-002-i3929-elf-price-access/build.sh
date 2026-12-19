#!/usr/bin/env bash
# Stage the price probe, adding two address-taken methods before cargo.
set -eu
out=$1
[[ "$out" =~ ^work/[a-zA-Z0-9_-]+$ ]]
p=research/work-items/RE-002-i3929-elf-price-readers
export SERIES="$(dirname "$0")/series.rs"
sed '/^    RUSTFLAGS=/i\    cat "$SERIES" >>"$p"
     s/-Ccodegen-units=16/-Ccodegen-units=1/' "$p/build.sh" | bash -eu -s -- "$out"
