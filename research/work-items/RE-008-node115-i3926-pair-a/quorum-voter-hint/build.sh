# SPDX-License-Identifier: MIT
set -eu
q=$(dirname "$0")
w=$1
h=research/work-items/RE-008-node115-vote-quorum-variants/harness
python3 - "$h/base/src/lib.rs" "$q/iterator.rs" "$w/stepped.rs" <<'PY'
from pathlib import Path
import sys
base, method, out = map(Path, sys.argv[1:])
s = base.read_text()
at = s.index('    #[inline]', s.index("Iterator for Iter<"))
assert s.count('Self::Large(rows) => rows.next(),') == 1
s = s[:at] + method.read_text() + s[at:]
out.write_text(s.replace('Self::Large(rows) => rows.next(),',
                         'Self::Large(rows) => next_tree(rows),') + """
#[inline(never)]
fn next_tree<'a, K, V>(tree: &mut btree_map::Iter<'a,K,V>) -> Option<(&'a K,&'a V)> {
    tree.next()
}
""")
PY
rc=$(rustup which rustc --toolchain 1.95.0)
cd "$w"
flags=(-O -Coverflow-checks=yes --remap-path-prefix="$PWD=/probe")
for run in a b; do
    dest="$run/hint"
    mkdir -p "$dest"
    "$rc" "${flags[@]}" --crate-type=rlib -Ccodegen-units=8 --edition=2024 --crate-name=base stepped.rs -o "$dest/libbase.rlib"
    "$rc" "${flags[@]}" --crate-type=staticlib -Clto=thin -Ccodegen-units=6 -Crelocation-model=pie \
        -Cllvm-args=-import-instr-limit=80 --edition=2021 --crate-name=vote_quorum_probe grow.rs \
        --extern base="$dest/libbase.rlib" -o "$dest/libvote.a"
    (cd "$dest" && ar x libvote.a $(ar t libvote.a | grep '^libvote.vote_quorum_probe.*o$'))
done
