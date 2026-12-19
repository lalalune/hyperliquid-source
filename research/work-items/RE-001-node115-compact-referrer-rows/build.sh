#!/usr/bin/env bash
set -euo pipefail
[[ $1 =~ ^[a-zA-Z0-9_-]+$ ]]
base=research/work-items
h=$base/RE-004-node115-token-info-writers/harness
p=$base/RE-004-fees-referrer-row
d=work/fees-referrer-row
mkdir -p "$d/$1" "$d/$1-old"
python3 - "$d/$1.rs" <<'PY'
from pathlib import Path
import sys
base = Path('research/work-items')
row = (base/'RE-004-fees-referrer-row/referrer.rs').read_text()
maps = (base/'RE-001-i3914-l1-map-eq-and-cmp-wave2/l1_map_eq_cmp.rs').read_text()
# Put the generic type and PartialEq next to the Serialize impl. Avoid the
# name Entries, already used for the referrer's address map.
maps = maps[maps.index('use std::collections'):maps.index('impl<K: Eq, V: Eq> Eq')]
maps = maps.replace('use std::hint::black_box;', '').replace('Entries', 'EitherIter')
source = row[:row.index('#[path')] + maps + row[row.index('impl<K: Serialize'):]
Path(sys.argv[1]).write_text(source.replace('"../RE-', '"../../research/work-items/RE-'))
PY
cargo +1.95.0 build --offline --locked -j3 --release -p token_info_bin \
    --manifest-path "$h/Cargo.toml" --target-dir "$d/$1-deps"
libs=$d/$1-deps/release/deps
args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs")
for dep in serde serde_json tikv_jemallocator chrono rmp_serde; do
    files=("$libs/lib$dep-"*.rlib)
    [[ ${#files[@]} == 1 && -f ${files[0]} ]]
    args+=(--extern "$dep=${files[0]}")
done
for variant in "$1" "$1-old"; do
    src=$d/$1.rs
    if [[ $variant == "$1-old" ]]; then src=$p/referrer.rs; fi
    rustc +1.95.0 "${args[@]}" --crate-name user -Ccodegen-units=16 -Clto=thin \
        -Cllvm-args=-inline-threshold=200 -Csymbol-mangling-version=v0 -Cllvm-args=-inlinecold-threshold=120 \
        -Cllvm-args=-unswitch-threshold=150 -Csave-temps --out-dir "$d/$variant" "$src"
done
rustc +1.95.0 "${args[@]}" --crate-name user --test "$d/$1.rs" -o "$d/$1/tests"
"$d/$1/tests" --test-threads=1 tests::
