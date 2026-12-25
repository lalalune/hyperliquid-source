# MIT, RE-008 #3926. Run after quorum-fold-join.
set -eu
w=$1
p=$(dirname "$(dirname "$0")")
python3 - "$w" <<'PY'
from pathlib import Path
import sys
w = Path(sys.argv[1])
src = (w/'total.rs').read_text()
needle = '#[inline(never)]\nfn lookup_ring'
assert src.count(needle) == 1
(w/'ring.rs').write_text(src.replace(needle, '#[inline(always)]\nfn lookup_ring'))
PY
rc=$(rustup which rustc --toolchain 1.95.0)
flags=(--remap-path-prefix="$PWD/$w=/probe" --remap-path-prefix="$PWD=/repo" --crate-type=rlib -O -Coverflow-checks=yes -Crelocation-model=pie)
for run in a b; do
    (cd "$w"
     d="$run/ring"
     mkdir "$d"
     "$rc" "${flags[@]}" -Ccodegen-units=4 -Cllvm-args=-inline-threshold=195 \
        -Cllvm-args=-import-instr-limit=100 --edition=2024 --crate-name=base ring.rs -o "$d/libbase.rlib"
     "$rc" "${flags[@]}" -Ccodegen-units=6 -Cllvm-args=-import-instr-limit=80 --edition=2021 \
        --crate-name=vote_quorum_probe weighted.rs --extern base="$d/libbase.rlib" -o "$d/libvote.rlib"
     cd "$d"
     ar x libbase.rlib
     ar x libvote.rlib)
done
d="$w/a/ring"
"$rc" --edition=2021 --test -O "$p/quorum-weight-join/cases.rs" --extern base="$d/libbase.rlib" \
    --extern vote_quorum_probe="$d/libvote.rlib" -L dependency="$d" -o "$d/cases"
