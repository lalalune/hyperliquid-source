#!/bin/bash
# Static Rust probes. Never run the linked outputs.
set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || { [ "$#" -eq 2 ] && [ "$2" != negative ]; }; then
    echo "usage: $0 <arg1> [negative]" >&2
    exit 2
fi
packet=$(dirname "$0")
p=research/work-items
src="$p/RE-001-node115-foundation-l1map-insert-calls/src/l1_map"
for mode in snapshot address record; do
    dir=$1/$mode
    mkdir -p "$dir/base/src/l1_map"
    cp "$p/RE-001-foundation-entry-2dba5e0/allocator.rs" "$dir/"
    cp "$src"/{entry,mod}.rs "$dir/base/src/l1_map/"
    case $mode in
        snapshot) cp "$packet/main.rs" "$dir/" ;;
        address) cp "$p/RE-001-foundation-insert-2dbf410/"*.rs "$dir/" ;;
        record) cp "$p/RE-001-foundation-insert-2dc4330/main.rs" "$dir/" ;;
    esac
    if [[ ${2:-} != negative ]]; then
        (cd "$dir" && python3 -) < "$packet/borrow.py"
    fi
    (
    cd "$dir"
    if [[ $mode == address ]]; then
python3 - <<'PY'
from pathlib import Path
# Match the two-crate signatures of the original negative probe.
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
    else
        args=()
        if [[ $mode == record ]]; then args=(--cfg record); fi
rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu -Copt-level=3 \
    -Coverflow-checks=yes -Ccodegen-units=256 -Csymbol-mangling-version=v0 \
    -Csave-temps -Clto=thin -Clink-arg=-Wl,--unresolved-symbols=ignore-all --crate-name=probe "${args[@]}" main.rs
    fi
    )
done
