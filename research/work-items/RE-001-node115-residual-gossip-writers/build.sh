#!/bin/bash
set -euo pipefail
p=research/work-items/RE-008-node115-clocked-consensus-records
here=$(realpath "$(dirname "$0")")
test ! -e "$1"
mkdir "$1"
cat "$p/fields.rs" "$here/extra.rs" >"$1/fields.rs"
sed -e '/^python3 -B .*census.py/d' -e 's@tmp=$(mktemp .*@tmp=$here@' "$p/build.sh" >"$1/build.sh"
bash "$1/build.sh"
