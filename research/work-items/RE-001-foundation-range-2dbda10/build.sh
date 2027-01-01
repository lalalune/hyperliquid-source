#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
mkdir -p "$1"
cp "$(dirname "$0")/probe.rs" "$1/"
cd "$1"
rustc +1.95.0 --edition=2024 --target=x86_64-unknown-linux-gnu -C opt-level=3 \
    -C overflow-checks=yes --crate-type=cdylib -C lto=thin -C codegen-units=16 \
    -C save-temps --crate-name=down probe.rs -o down.so
