#!/bin/bash
set -eo pipefail
test ! -e "$1"
p=research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave11
cp -R "$p/harness" "$1"
sed -i 's/NoUnw632/NoUnw648/g;s/; 79\]/; 81]/g;s/<NoUnw648>(), 0x278/<NoUnw648>(), 0x288/' "$1/src/main.rs"
opts=(--offline --locked --manifest-path "$1/Cargo.toml" -j2)
cargo +1.95.0 test "${opts[@]}"
cargo +1.95.0 rustc "${opts[@]}" --release -- -Csave-temps
nm -CS "$1"/target/release/node-runtime-first-party-logic-wave11 |grep 'S584'
