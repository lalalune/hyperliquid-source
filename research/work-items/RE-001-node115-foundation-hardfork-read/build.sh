#!/usr/bin/env bash
# Build the RE-012 replay-counter probe with one extra reader instance (hashes.rs).
# usage: hbuild.sh OUT LOCKDEPS BASEDEPS UTCDEPS [variant]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
src=research/work-items/RE-012-node115-replay-counter-5647da0
stage=$(mktemp -d "${TMPDIR:-/tmp}/hashes.XXXXXX")
cp "$src/build.sh" "$src/read.rs" "$stage/"
cat "$src/related.rs" "$here/hashes.rs" > "$stage/related.rs"
sed -i 's/probe::retain_readers();/probe::retain_hashes();/' "$stage/build.sh"
if [[ ${HASHES_VARIANT:-} == nosink ]]; then
    # Control: no second owner of the payload, so its drop glue is not kept out of line.
    sed -i '/^\/\/ A second owner/,/^}/d; /black_box(sink as/d' "$stage/related.rs"
fi
bash "$stage/build.sh" "$@"
rm -rf "$stage"
