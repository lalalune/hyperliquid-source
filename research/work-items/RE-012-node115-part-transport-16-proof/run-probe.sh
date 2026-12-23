#!/bin/bash
set -eu
dir=$(mktemp -d work/t16.XXXXXXXX)
trap 'rm -rf "$dir"' EXIT
rustc +1.95.0 --edition=2021 -O --crate-type=rlib --crate-name node115_tcp_bincode_error \
    src/node115-tcp-bincode-error/lib.rs -o "$dir/liberror.rlib"
rustc +1.95.0 --edition=2021 -O "$(dirname "$0")/probe.rs" \
    --extern node115_tcp_bincode_error="$dir/liberror.rlib" -o "$dir/probe"
"$dir/probe"
