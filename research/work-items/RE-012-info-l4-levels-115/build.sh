#!/usr/bin/env bash
set -euo pipefail
d=${1:?fresh path under work}
[[ "$d" = work/* && ! -e "$d" ]]
mkdir -p "$d"/{main,fusion,tag}
cp research/work-items/RE-006-i3915-perp-rows/row.rs "$d/"
python3 - "$d" <<'PY'
from pathlib import Path
import sys

out = Path(sys.argv[1])
src = Path("research/work-items/RE-012-info-collector-order-115/levels.rs").read_text()
a, b = src.index("use std::collections"), src.index("/// The target")
c, d = src.index("impl<K, V> SmallMap"), src.index("#[repr(C)]")
# Publish just the map, iterator state and constructor in the upstream crate.
maps = src[a:b].replace("enum Inner", "pub enum Inner").replace("(Inner<'a,", "(pub Inner<'a,")
maps += src[c:d].replace("    #[inline]\n", "")
(out / "maps.rs").write_text(maps)
# The local newtype retains the original specialized next and renderer calls.
local = """use maps::{Inner, SmallMap};
use std::collections::btree_map;
pub struct Iter<'a, K, V>(maps::Iter<'a, K, V>);
"""
levels = src[:a] + local + src[b:c].replace("self.0 {", "self.0.0 {") + src[d:]
levels = levels.replace("in s.iter()", "in Iter(s.iter())")
levels = levels.replace("slot.tag == 2", "slot.tag == if cfg!(tag) { 3 } else { 2 }")
(out / "levels.rs").write_text(levels)
PY
flags=(+1.95.0 -O --edition=2024 -Coverflow-checks=yes --crate-type=rlib -Ccodegen-units=2
       "--remap-path-prefix=$d=l4")
rustc "${flags[@]}" --out-dir "$d" "$d/maps.rs"
for mode in main fusion tag; do
    args=(-Cllvm-args=-disable-tail-duplicate)
    if [[ $mode == fusion ]]; then args+=(-Cllvm-args=-misched-fusion=false); fi
    rustc "${flags[@]}" "${args[@]}" --cfg "$mode" --extern maps="$d/libmaps.rlib" \
        --out-dir "$d/$mode" "$d/levels.rs"
    (cd "$d/$mode" && ar x liblevels.rlib && sha256sum *.o)
done
