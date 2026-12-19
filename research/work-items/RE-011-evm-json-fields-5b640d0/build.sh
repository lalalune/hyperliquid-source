#!/usr/bin/env bash
# Reuse the compact harness, substituting a four-field JSON representation.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
base=research/work-items/RE-011-evm-compact-5b63c30
scratch=$1-input
mkdir "$scratch"
sed '/^pub struct Signature {/,$d' "$base/block.rs" | sed '$d' > "$scratch/block.rs"
cat "$here/fields.rs" >> "$scratch/block.rs"
sed -n '/^type Address = /,$p' "$base/block.rs" >> "$scratch/block.rs"
cp "$base/build.sh" "$scratch/build.sh"
case "$2" in
pretty) sed -i 's/to_writer(Buf/to_writer_pretty(Buf/' "$scratch/build.sh" ;;
compact|vec) ;;
*) exit 2 ;;
esac
if [[ ${3:-} == renamed ]]; then
    sed -i 's/"yParity"/"yParitX"/; /pub signature: Signature/i\    #[serde(rename = "signaturX")]' "$scratch/block.rs"
fi
bash "$scratch/build.sh" "$1" "$2"
