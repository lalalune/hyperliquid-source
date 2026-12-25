# MIT. After quorum-selection-callees/build.sh
set -eu
p=$(dirname "$(dirname "$0")")
w=$1
mkdir -p "$w/node/src/consensus"
cp "$(dirname "$0")/validator_stakes.rs" "$w/node/src/consensus/"
python3 - "$w" <<'PY'
from pathlib import Path
import sys
w = Path(sys.argv[1])
s = (w/'ring.rs').read_text()
s = s[:s.index('pub trait SatSum')] + 'include!("node/src/consensus/validator_stakes.rs");\n' + s[s.index('use std::collections::BTreeSet;'):]
s = s[:s.index('pub fn ext_weigh')] + s[s.index('// Additional uses'):]
(w/'location.rs').write_text(s)
PY
rc=$(rustup which rustc --toolchain 1.95.0)
flags=(--remap-path-prefix="$PWD/$w=/probe" --remap-path-prefix="$PWD=/repo" --crate-type=rlib -O -Coverflow-checks=yes -Crelocation-model=pie)
for run in a b; do
    (cd "$w"
     d="$run/location"
     mkdir "$d"
     "$rc" "${flags[@]}" -Ccodegen-units=4 -Cllvm-args=-inline-threshold=195 \
        -Cllvm-args=-import-instr-limit=100 --edition=2024 --crate-name=base location.rs -o "$d/libbase.rlib"
     "$rc" "${flags[@]}" -Ccodegen-units=6 -Cllvm-args=-import-instr-limit=80 --edition=2021 \
        --crate-name=vote_quorum_probe weighted.rs --extern base="$d/libbase.rlib" -o "$d/libvote.rlib"
     cd "$d"
     ar x libbase.rlib
     ar x libvote.rlib)
done
d="$w/a/location"
"$rc" --edition=2021 --test -O "$p/quorum-weight-join/cases.rs" --extern base="$d/libbase.rlib" \
    --extern vote_quorum_probe="$d/libvote.rlib" -L dependency="$d" -o "$d/cases"
"$d/cases" --test-threads=1
