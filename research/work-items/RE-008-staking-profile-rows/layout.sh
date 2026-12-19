#!/bin/bash
set -euo pipefail
deps="$1/x86_64-unknown-linux-gnu/release/deps"
libs=("$deps"/libalt_state_decode-*.rlib)
test "${#libs[@]}" = 1
rustc +1.95.0 --target x86_64-unknown-linux-gnu --edition=2021 --crate-type lib \
    -C opt-level=3 --emit=obj -L "dependency=$1/release/deps" -L "dependency=$deps" --extern "alt_state_decode=${libs[0]}" \
    "$(dirname "$0")/layout.rs" -o "$1/profile-layout.o"
