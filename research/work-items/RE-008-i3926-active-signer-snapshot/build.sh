#!/usr/bin/env bash
# Usage: build.sh work/NEW_DIRECTORY, from the repository root. Nothing is linked or run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
map=research/work-items/RE-008-staking-profile-signers-3dc9ec0/bridge.rs
rust=(rustc +1.95.0 --edition=2024 -Awarnings -Copt-level=3 -Coverflow-checks=yes)
mkdir "$1"
"${rust[@]}" --crate-type=rlib --crate-name bridge -o "$1/libbridge.rlib" "$map"
for kind in high low; do
    mkdir "$1/$kind"
    "${rust[@]}" --cfg "$kind" --crate-type=cdylib --crate-name probe -Ccodegen-units=16 -Clto=thin -Csave-temps \
        -Clinker=true --extern bridge="$1/libbridge.rlib" --out-dir "$1/$kind" "$here/lib.rs"
done
