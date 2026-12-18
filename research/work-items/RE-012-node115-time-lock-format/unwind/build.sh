#!/usr/bin/env bash
set -euo pipefail
# From repository root. Use the previous paired build roots and a new output directory.
out=$1
here=$(dirname "$0")
p=research/work-items/RE-012-node115-time-lock-format
mkdir "$out"
cp "$here/fields.rs" "$out"
cp "$p/build.sh" "$out"
sed 's/: bool/: u8/g' "$out/fields.rs" >"$out/bytes.rs"
sed 's/b0: bool, .*b5: bool,/fields: [bool; 6],/' "$out/fields.rs" >"$out/array.rs"
for variant in fields bytes array; do
    bash "$out/build.sh" "$2" "$out/$variant-A" "$variant"
    bash "$out/build.sh" "$3" "$out/$variant-B" "$variant"
done
