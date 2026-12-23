#!/usr/bin/env bash
# build.sh OUT UNITS: the harness of RE-002-node115-state-sequence-writers (mode state) with seq.rs added as module p07 and impl-serde 0.4.0 as a dependency, ThinLTO, UNITS codegen units.
# Leaves the objects in OUT/objects. Run from any directory; paths are taken from this file's location.
set -eu
here=$(cd "$(dirname "$0")" && pwd); items=$(dirname "$here"); base=$items/RE-002-node115-state-sequence-writers
(cd "$base" && sha256sum --quiet -c MANIFEST.sha256)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
cp "$base/build.sh" "$work/build.sh"; cp -r "$base/harness" "$work/harness"
# the base script finds the repository from its own location: point it back at the repository
root=$(cd "$items/../.." && pwd)
sed -i "s|^here=.*|here=$work; items=$items; root=$root|" "$work/build.sh"
cp "$here/seq.rs" "$work/harness/l/src/p07.rs"
sed -i 's/^pub mod small;$/pub mod small;\npub mod p07;/' "$work/harness/l/src/body.rs"
sed -i 's/^    #\[cfg(feature = "r-small")\] small::run();$/&\n    p07::run();/' "$work/harness/l/src/body.rs"
grep -c '^pub mod p07;$' "$work/harness/l/src/body.rs"; grep -c '^    p07::run();$' "$work/harness/l/src/body.rs"
# the key hash is written by the vendored impl-serde 0.4.0, as in the node (to_hex_raw through the GOT)
cp -r "$root/src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0" "$work/harness/impl-serde"; chmod -R u+w "$work/harness/impl-serde"
sed -i '/^\[dev-dependencies/,/^$/d; /^\[\[bench/,/^$/d' "$work/harness/impl-serde/Cargo.toml"
sed -i 's|^rmp-serde = "=1.3.0"$|&\nimpl-serde = { path = "../impl-serde" }|' "$work/harness/l/Cargo.toml"
grep -c '^impl-serde = ' "$work/harness/l/Cargo.toml"
bash "$work/build.sh" "$1" state "$2"
