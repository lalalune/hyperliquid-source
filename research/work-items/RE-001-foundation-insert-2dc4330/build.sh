#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
p=research/work-items
for mode in unit split record; do
    dir=$1/$mode
    mkdir -p "$dir/base/src/l1_map"
    cp "$(dirname "$0")/main.rs" "$p/RE-001-foundation-entry-2dba5e0/allocator.rs" "$dir/"
    cp "$p/RE-001-node115-foundation-l1map-insert-calls/src/l1_map/"{entry,mod}.rs "$dir/base/src/l1_map/"
    cfg=$mode
    if [[ $mode == split ]]; then
        cfg=unit
        python3 - "$dir/base/src/l1_map/entry.rs" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
old = """    pub fn insert(self, value: V) -> &'a mut V {
        self.insert_entry(value).into_mut()
    }"""
new = """    #[inline(always)]
    pub fn insert(self, value: V) -> &'a mut V {
        match self {
            Self::Small { map, idx, key } => {
                map.insert(idx, (key, value));
                OccupiedEntry::Small { map, idx }.into_mut()
            }
            Self::Large(entry) => Self::Large(entry).insert_entry(value).into_mut(),
        }
    }"""
data = path.read_text()
assert data.count(old) == 1
path.write_text(data.replace(old, new))
PY
    fi
    (cd "$dir" && rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu \
        -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=256 -Csymbol-mangling-version=v0 \
        --emit=llvm-ir,link -Csave-temps -Clto=thin -Clink-arg=-Wl,--unresolved-symbols=ignore-all \
        --crate-name=probe --cfg "$cfg" main.rs)
done
