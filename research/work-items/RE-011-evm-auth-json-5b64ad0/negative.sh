#!/usr/bin/env bash
set -eu
base=research/work-items/RE-011-evm-wire-json-5b61290
mkdir "$1-control"
cp "$base"/{Cargo.lock,quantities.rs,retain.rs} "$1-control/"
cp "$base/build.sh" "$1-control/build.sh"
sed -i '/^    sed -i .*enum TransactionWire/c\    sed -i \x27/^pub struct SignedAuthorizationWire {/,/^}/s/pub y_parity: u8/#[serde(rename = "yParitX")] pub y_parity: u8/\x27 "$main"' "$1-control/build.sh"
bash "$1-control/build.sh" "$1" "$2" 2 renamed
