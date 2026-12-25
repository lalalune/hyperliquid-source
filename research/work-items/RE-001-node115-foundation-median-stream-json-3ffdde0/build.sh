#!/usr/bin/env bash
# build.sh OUT [plain|alone]: the struct reader harness of RE-002-node115-elf-json-struct-readers with one more struct.
# plain: no type parameter (control). alone: no second consumer of the tree (control).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); items=$(dirname "$here"); root=$(cd "$items/../.." && pwd)
base=$items/RE-002-node115-elf-json-struct-readers
mkdir "$1"; out=$(cd "$1" && pwd)
cp -R "$base/src" "$base/Cargo.lock" "$out/"
sed "s#\"\.\./\.\./\.\./src#\"$root/src#; s#\"\.\./RE-002#\"$items/RE-002#; s#^second = \[\]#second = []\nplain = []\nalone = []#" "$base/Cargo.toml" >"$out/Cargo.toml"
# #115 has serde_json 1.0.151 or 1.0.152 (panic location read.rs 570:9), the base harness 1.0.154.
json=$root/src/global-constants/vendor/serde_json-1.0.152
sed -i "s#\"[^\"]*/vendor/serde_json-1.0.154\"#\"$json\"#; s/1\.0\.154/1.0.152/g" "$out/Cargo.toml" "$out/Cargo.lock"
cat "$here/tracker.rs" >>"$out/src/second.rs"
cat "$here/tree.rs" >>"$out/src/main.rs"
sed -i 's/^crate::capture::readers! {$/crate::capture::readers! {\n    at_3ffdde0::Tracker;/' "$out/src/second.rs"
sed -i 's/^    structs::all();$/    #[cfg(not(feature = "alone"))]\n    black_box(tree_rows as *const ());\n    structs::all();/' "$out/src/main.rs"
grep -q 'at_3ffdde0::Tracker;' "$out/src/second.rs"; grep -q 'black_box(tree_rows' "$out/src/main.rs"
# Nothing is linked: the allocator has no definition.
RUSTFLAGS="-Csymbol-mangling-version=v0 --remap-path-prefix=$json=/z_vendor/serde_json" CARGO_INCREMENTAL=0 cargo +1.95.0 rustc --manifest-path "$out/Cargo.toml" --offline --locked \
    --release --quiet -j4 --features "second${2:+,$2}" -- -Csave-temps -Clinker=true
