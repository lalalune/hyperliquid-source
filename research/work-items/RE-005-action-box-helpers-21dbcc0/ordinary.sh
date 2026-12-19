#!/bin/bash
set -euo pipefail
out=${1:?fresh directory in work}
d=$(dirname "$0")
old=research/work-items/RE-005-action-setglobal-drop-21d9280
mkdir "$out"
cp "$d/ordinary.rs" "$out/driver.rs"
for units in 7 16; do
    sed "s/codegen-units=16/codegen-units=$units/" "$old/build.sh" > "$out/compile.sh"
    CARGO_TARGET_DIR="$PWD/$out/deps" bash "$out/compile.sh" "$out/n$units"
done
