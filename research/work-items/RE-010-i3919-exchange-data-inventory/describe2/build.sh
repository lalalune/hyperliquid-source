#!/bin/sh
# build.sh OUT: rebuild the RE-009 owned-tree-map-readers variants with that packet's own recipe (which already passes
# -C save-temps) under OUT/RE-009-node115-owned-tree-map-readers, then describe the rebuilt bodies with extract.py.
set -eu
root=$(cd "$(dirname "$0")/../../../.." && pwd)
out=$(mkdir -p "${1:?usage: build.sh <output-directory>}" && cd "$1" && pwd)
here=$root/research/work-items/RE-010-i3919-exchange-data-inventory/describe2
JOBS=${JOBS:-${CARGO_BUILD_JOBS:-4}} bash "$root/research/work-items/RE-009-node115-owned-tree-map-readers/build.sh" \
  "$out/RE-009-node115-owned-tree-map-readers"
python3 "$here/extract.py" "$out"
