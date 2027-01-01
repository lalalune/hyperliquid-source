#!/bin/bash
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 <arg1> <arg2>" >&2
    exit 2
fi
here=$(dirname "$0")
base=research/work-items/RE-001-abi-error-3897e00
mkdir -p "$2"
# Reuse the locked probe and library split.
cp "$here/tuple.rs" "$2/error.rs"
# Change only the control to use Alloy's tuple detokenizer directly.
sed 's@^            sed -i .*@            sed -i "s/Ok(extract(\&token))/Ok(Item::detokenize(token))/" "$dir/core_writer.rs"@'     "$base/build.sh" > "$2/build.sh"
bash "$2/build.sh" "$1" "$2"
