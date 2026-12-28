#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -eu
root=$(pwd)
prior=$root/research/work-items/RE-004-i3908-spot-dust-caller
out=$1
mkdir "$out"
cd "$out"
export TMPDIR=$PWD
rc() {
    rustup run 1.95.0 rustc --crate-type=lib --target x86_64-unknown-linux-gnu \
        -Ccodegen-units=1 -Copt-level=3 -Coverflow-checks=yes -L . "$@"
}
# Request codegen metadata for cross-crate MIR, skipping LLVM optimization of chrono.
rc --edition=2021 --emit=metadata --crate-name num_traits --cfg 'feature="std"' \
    "$root/src/node-runtime/vendor/num-traits-0.2.19/src/lib.rs"
rc --edition=2021 --emit=metadata,llvm-bc=chrono.bc -Cno-prepopulate-passes \
    --crate-name chrono --cfg 'feature="std"' --cfg 'feature="alloc"' \
    --extern num_traits=libnum_traits.rmeta "$root/src/node115-base/vendor/chrono-0.4.38/src/lib.rs"
python3 -I - "$root" "$prior/harness" <<'PY'
from pathlib import Path
import sys
root, harness = map(Path, sys.argv[1:])
# Use the MIT sources verbatim except for paths, two inline hints and
# omission of the unrelated parallel collector and its trait impls.
def replace(s, a, b):
    assert s.count(a) == 1
    return s.replace(a, b)

def omit(s, a, b):
    return s[:s.index(a)] + s[s.index(b, s.index(a)):]

s = (harness / 'lib.rs').read_text()
s = omit(s, 'use rayon::', '#[repr(C)]\npub struct UserState')
s = omit(s, '/// 0x3bf7ab5', 'mod available')
s = replace(s, '../../../../src/node115-base/src/l1_map.rs', 'map.rs')
s = replace(s, '../../../../src/', str(root / 'src') + '/')
Path('filter.rs').write_text(s)
s = (root / 'src/node115-base/src/l1_map.rs').read_text()
sig = '    pub fn insert(&mut self, key: K, value: V)'
Path('map.rs').write_text(replace(s, sig, '    #[inline(never)]\n' + sig))
s = (harness / 'calendar/lib.rs').read_text()
s = replace(s, '../../../../../src/', str(root / 'src') + '/')
Path('period.rs').write_text(replace(s, 'pub fn deadline', '#[inline(always)] pub fn deadline'))
PY
rc --edition=2024 --emit=link --crate-name period --extern chrono=libchrono.rmeta period.rs
for model in pic pie; do
    rc --edition=2024 --emit=obj --extern chrono=libchrono.rmeta --extern period=libperiod.rlib \
        -Crelocation-model="$model" filter.rs -o "$model.o"
done
