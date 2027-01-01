#!/bin/bash
set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || { [ "$#" -eq 2 ] && [ "$2" != negative ]; }; then
    echo "usage: $0 <arg1> [negative]" >&2
    exit 2
fi
p=research/work-items
mkdir -p "$1/base/src/l1_map"
cp "$p/RE-001-foundation-insert-2dbf410/"{main,views,drain}.rs "$p/RE-001-foundation-entry-2dba5e0/allocator.rs" "$1/"
cp "$p/RE-001-node115-foundation-l1map-insert-calls/src/l1_map/"{entry,mod}.rs "$1/base/src/l1_map/"
if [[ ${2:-} != negative ]]; then
    (cd "$1" && python3 -) < "$p/RE-001-foundation-insert-2dc2a60/borrow.py"
fi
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
# Swap the map key and the set element widths throughout both crates.
for path in [Path("main.rs"), Path("views.rs"), folder / "mod.rs"]:
    src = path.read_text()
    assert "[u8;20]" in src and "BTreeSet<u64>" in src
    path.write_text(src.replace("[u8;20]", "u64").replace("BTreeSet<u64>", "BTreeSet<[u8;20]>"))
p = Path("drain.rs")
p.write_text(p.read_text().replace("u64", "[u8;20]"))
PY
flags=(--edition=2021 --target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes
       -Ccodegen-units=256 -Csave-temps -Csymbol-mangling-version=v0)
rustc +1.95.0 "${flags[@]}" -Cembed-bitcode=yes --crate-type rlib views.rs
rustc +1.95.0 "${flags[@]}" -Clto=thin -C link-arg=-Wl,--unresolved-symbols=ignore-all \
  --crate-name=nested --extern views=libviews.rlib main.rs -o nested
