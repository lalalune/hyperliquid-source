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
cat >>base/src/l1_map/mod.rs <<'RS'
mod inner {
    use super::{btree_map, OccupiedEntry};
    pub fn tree<'a, K: Ord, V>(edge: btree_map::VacantEntry<'a, K, V>, value: V)
        -> OccupiedEntry<'a, K, V>
    {
        OccupiedEntry::Large(edge.insert_entry(value))
    }
}
RS
python3 - <<'PY'
from pathlib import Path
p = Path("base/src/l1_map/entry.rs")
s = p.read_text()
s = s[:s.index("impl<'a, K: Ord, V> VacantEntry")]
s = s.replace("entry.insert(default)", "entry.insert_entry(default).into_mut()")
s = s.replace("entry.insert(make())", "entry.insert_entry(make()).into_mut()")
s = s.replace("pub fn get_mut", "#[inline(always)] pub fn get_mut")
s = s.replace("pub fn into_mut", "#[inline(always)] pub fn into_mut")
p.write_text(s)
PY
cat >>base/src/l1_map/entry.rs <<'RS'
impl<'a, K: Ord, V> OccupiedEntry<'a, K, V> {
    fn compact(mut self) -> Option<(&'a mut std::collections::VecDeque<(K, V)>, usize)> {
        match self {
            Self::Small { map, idx } => Some((map, idx)),
            Self::Large(ref mut edge) => {
                edge.get_mut();
                None
            }
        }
    }
}

impl<'a, K: Ord, V> VacantEntry<'a, K, V> {
    #[inline(always)]
    pub fn insert(self, value: V) {
        self.add(value);
    }

    fn add(self, value: V) {
        let row = match self {
            Self::Small { map, idx, key } => {
                map.insert(idx, (key, value));
                Some((map, idx))
            }
            Self::Large(entry) => super::inner::tree(entry, value).compact(),
        };
        if let Some((map, idx)) = row {
            OccupiedEntry::row_mut(map, idx);
        }
    }

    pub fn insert_entry(self, value: V) -> OccupiedEntry<'a, K, V> {
        match self {
            Self::Small { map, idx, key } => {
                map.insert(idx, (key, value));
                OccupiedEntry::Small { map, idx }
            }
            Self::Large(entry) => super::inner::tree(entry, value),
        }
    }
}
RS
rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu -Copt-level=3 \
    -Coverflow-checks=yes -Ccodegen-units=256 -Csymbol-mangling-version=v0 \
    -Csave-temps -Clto=thin -Clink-arg=-Wl,--unresolved-symbols=ignore-all --crate-name=probe main.rs
