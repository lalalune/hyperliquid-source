set -eu
z=research/work-items/RE-008-node115-i3926-pair-a/quorum-grow-link
w=$1
python3 - "$z/allocator.rs" "$w" <<'PY'
from pathlib import Path
import sys
alloc, w = map(Path, sys.argv[1:])
s = (w/'joined.rs').read_text()
(w/'grow.rs').write_text(s[:s.index('unsafe impl GlobalAlloc')] +
                         alloc.read_text() + s[s.index('#[global_allocator]'):])
PY
rc=$(rustup which rustc --toolchain 1.95.0)
flags=(--remap-path-prefix="$PWD/$w=/probe" --remap-path-prefix="$PWD=/repo")
cd "$w"
for run in a b; do
    mkdir "$run/grow"
    common=(-O -Coverflow-checks=yes -Ccodegen-units=6 -Crelocation-model=pie
            -Cllvm-args=-import-instr-limit=80 --edition=2021 --crate-name=vote_quorum_probe
            grow.rs --extern base="$run/libbase.rlib")
    "$rc" "${flags[@]}" "${common[@]}" --crate-type=rlib -o "$run/grow/local.rlib"
    "$rc" "${flags[@]}" "${common[@]}" --crate-type=staticlib -Clto=thin -o "$run/grow/libvote.a"
    (cd "$run/grow"
     ar x libvote.a $(ar t libvote.a | grep '^libvote.vote_quorum_probe.*o$')
     mkdir local
     cd local
     ar x ../local.rlib)
done
