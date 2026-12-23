#!/usr/bin/env bash
# build.sh OUT UNITS: the harness of RE-002-node115-state-sequence-writers (mode state) with ip.rs added, ThinLTO, UNITS codegen units.
# Leaves the objects in OUT/objects. Run from any directory; paths are taken from this file's location.
set -eu
here=$(cd "$(dirname "$0")" && pwd); items=$(dirname "$here"); base=$items/RE-002-node115-state-sequence-writers
(cd "$base" && sha256sum --quiet -c MANIFEST.sha256)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
cp "$base/build.sh" "$work/build.sh"; cp -r "$base/harness" "$work/harness"
# the base script finds the repository from its own location: point it back at the repository
root=$(cd "$items/../.." && pwd)
sed -i "s|^here=.*|here=$work; items=$items; root=$root|" "$work/build.sh"
cp "$here/ip.rs" "$work/harness/l/src/ip.rs"
# control: NO_SIBLING=1 drops the second (u64, usize) sequence
[ -z "${NO_SIBLING:-}" ] || sed -i "s/ all::<UsizeRows>();//" "$work/harness/l/src/ip.rs"
sed -i 's/^pub mod small;$/pub mod small;\npub mod ip;/' "$work/harness/l/src/body.rs"
sed -i 's/^    #\[cfg(feature = "r-small")\] small::run();$/&\n    ip::run();/' "$work/harness/l/src/body.rs"
grep -c '^pub mod ip;$' "$work/harness/l/src/body.rs"; grep -c '^    ip::run();$' "$work/harness/l/src/body.rs"
bash "$work/build.sh" "$1" state "$2"
