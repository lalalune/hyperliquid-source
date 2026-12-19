#!/bin/bash
set -euo pipefail
p=research/work-items/RE-008-node115-clocked-consensus-records
g=research/work-items/RE-001-node115-residual-gossip-writers
here=$(realpath "$(dirname "$0")")
test ! -e "$1"
mkdir "$1"
root=$(realpath "$1")
cat "$p/fields.rs" "$g/extra.rs" research/work-items/RE-001-node115-gossip-errors-2d4d750/extra.rs "$here/extra.rs" >"$root/fields.rs"
sed -e '/^python3 -B .*census.py/d' -e 's@tmp=$(mktemp .*@tmp=$here@' \
    "$p/build.sh" >"$root/build.sh"
bash "$root/build.sh"
