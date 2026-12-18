#!/bin/bash
# RE-001 #3929. Retain the other L1Map operations in the removal probe.
set -eu
out=$1
deps=$2
base=$3
p=research/work-items/RE-001-node115-client-map-removal
lib=$deps/reader/release/deps
t=$deps/tokio/release/deps
jem=("$lib"/libtikv_jemallocator-*.rlib)
tokio=("$t"/libtokio-*.rlib)
test "${#jem[@]}" = 1 && test "${#tokio[@]}" = 1 || exit 1
mkdir -p "$out"
python3 - "$p/map.rs" "$out/map.rs" <<'PY'
from pathlib import Path
import sys
src, dst = map(Path, sys.argv[1:])
text = src.read_text().replace('../../../src/', str(Path('src').resolve()) + '/')
mark = 'pub fn retain_symbol() {\n'
assert text.count(mark) == 1
extra = ''.join(f'    black_box(L1Map::<u64, Value>::{op} as *const ());\n'
                for op in ('get', 'get_mut', 'len', 'entry', 'insert'))
dst.write_text(text.replace(mark, mark + extra))
PY
rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes --crate-type=cdylib \
    --extern "tokio=${tokio[0]}" -L "dependency=$t" --extern "up=$base/libup.rlib" \
    --extern "tikv_jemallocator=${jem[0]}" -L "dependency=$lib" -Clto=thin \
    -Ccodegen-units=6 -Cllvm-args=-inline-threshold=226 -Csave-temps \
    "$out/map.rs" --out-dir "$out"
