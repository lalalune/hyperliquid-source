set -eu
z=$(dirname "$0")
p=$(dirname "$z")
h=research/work-items/RE-008-node115-vote-quorum-variants/harness
w=$1
python3 - "$h/base/src/lib.rs" "$z/weight.rs" "$w" <<'PY'
from pathlib import Path
import sys
base, rule, w = map(Path, sys.argv[1:])
s = base.read_text()
i = s.index('#[inline(never)]\npub fn ext_weigh')
j = s.index('#[inline(never)]\npub fn ext_share', i)
(w/'base.rs').write_text(s[:i]+rule.read_text()+s[j:])
src = (w/'joined.rs').read_text()
old = 'pub struct Weights(pub [u64; 5]);'
assert src.count(old) == 1
(w/'weighted.rs').write_text(src.replace(old, 'pub struct Weights(pub L1Map<Address, usize>);'))
PY
rc=$(rustup which rustc --toolchain 1.95.0)
flags=(--remap-path-prefix="$PWD/$w=/probe" --remap-path-prefix="$PWD=/repo" --crate-type=rlib -O -Coverflow-checks=yes -Crelocation-model=pie)
for run in a b; do
    (cd "$w"
     d="$run/weighted"
     mkdir "$d"
     "$rc" "${flags[@]}" -Ccodegen-units=8 --edition=2024 --crate-name=base base.rs -o "$d/libbase.rlib"
     "$rc" "${flags[@]}" -Ccodegen-units=6 -Cllvm-args=-import-instr-limit=80 --edition=2021 --crate-name=vote_quorum_probe weighted.rs --extern base="$d/libbase.rlib" -o "$d/libvote.rlib"
     cd "$d"
     ar x libbase.rlib
     ar x libvote.rlib)
done
d="$w/a/weighted"
for suite in "$p/tests.rs" "$z/cases.rs"; do
    "$rc" --edition=2021 --test -O "$suite" --extern base="$d/libbase.rlib" \
        --extern vote_quorum_probe="$d/libvote.rlib" -L dependency="$d" -o "$d/$(basename "$suite" .rs)"
done
"$rc" --edition=2021 -O "$z/before.rs" --extern base="$w/a/libbase.rlib" \
    --extern vote_quorum_probe="$w/a/new/libvote.rlib" -L dependency="$w/a/new" -o "$w/before"
