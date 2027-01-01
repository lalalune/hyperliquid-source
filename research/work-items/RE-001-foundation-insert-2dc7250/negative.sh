#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
p=$(dirname "$0")
src="$p/../RE-001-node115-foundation-l1map-insert-calls/src/l1_map"
mkdir -p "$1/base/src/l1_map"
cp "$p/main.rs" "$p/../RE-001-foundation-entry-2dba5e0/allocator.rs" "$1/"
cp "$src"/{entry,mod}.rs "$1/base/src/l1_map/"
cd "$1"
python3 - <<'PY'
from pathlib import Path
p = Path("base/src/l1_map/entry.rs")
s = p.read_text()
old = """    pub fn insert(self, value: V) -> &'a mut V {
        self.insert_entry(value).into_mut()
    }"""
new = """    #[inline(always)]
    pub fn insert(self, value: V) -> &'a mut V {
        match self {
            Self::Small {map, idx, key} => {
                map.insert(idx, (key, value));
                OccupiedEntry::Small {map, idx}
            }
            Self::Large(entry) => Self::Large(entry).insert_entry(value),
        }.into_mut()
    }"""
assert s.count(old) == 1 and s.count("    pub fn into_mut") == 1
p.write_text(s.replace(old, new).replace("    pub fn into_mut", "    #[inline(always)]\n    pub fn into_mut"))
PY
rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu -Copt-level=3 \
    -Coverflow-checks=yes -Ccodegen-units=256 -Csymbol-mangling-version=v0 \
    -Csave-temps -Clto=thin -Clink-arg=-Wl,--unresolved-symbols=ignore-all --crate-name=probe main.rs
