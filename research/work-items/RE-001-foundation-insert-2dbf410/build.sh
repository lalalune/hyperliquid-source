#!/bin/bash
# Run from the repository root. Only the saved post-ThinLTO objects are used.
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
p=research/work-items
src="$p/RE-001-node115-foundation-l1map-insert-calls/src/l1_map"
mkdir -p "$1/base/src/l1_map"
cp "$(dirname "$0")"/*.rs "$p/RE-001-foundation-entry-2dba5e0/allocator.rs" "$1/"
cp "$src"/{entry,mod}.rs "$1/base/src/l1_map/"
cd "$1"
python3 - <<'PY'
from pathlib import Path
# Specialize only the two insert signatures. Leave the MIT method bodies intact.
folder = Path("base/src/l1_map")
p = folder / "entry.rs"
s = p.read_text().replace("    /// Replace the value and return the previous one.",
    "}\nimpl<'a> OccupiedEntry<'a, crate::Key, crate::Value> {")
p.write_text(s.replace("pub fn insert(&mut self, value: V) -> V {",
    "pub fn insert(&mut self, value: crate::Value) -> crate::Value {"))
p = folder / "mod.rs"
s = p.read_text().replace("pub mod entry;", "pub use views::entry;")
s = s.replace("impl<K: Ord, V> L1Map<K, V> {",
    "type K = [u8;20];\ntype V = std::collections::BTreeSet<u64>;\nimpl L1Map<K, V> {")
p.write_text(s.replace("    pub fn entry", "}\nimpl<K: Ord, V> L1Map<K, V> {\n    pub fn entry"))
PY
flags=(--edition=2021 --target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes
       -Ccodegen-units=256 -Csave-temps -Csymbol-mangling-version=v0)
rustc +1.95.0 "${flags[@]}" -Cembed-bitcode=yes --crate-type rlib views.rs
rustc +1.95.0 "${flags[@]}" -Clto=thin -C link-arg=-Wl,--unresolved-symbols=ignore-all \
  --crate-name=nested --extern views=libviews.rlib main.rs -o nested
