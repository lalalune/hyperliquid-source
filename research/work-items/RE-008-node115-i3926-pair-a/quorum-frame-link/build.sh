set -eu
p=research/work-items/RE-008-node115-i3926-pair-a
h=research/work-items/RE-008-node115-vote-quorum-variants/harness
w=$(mktemp -d work/quorum-frame.XXXXXXXX)
echo "$w"
python3 - "$p/count.rs" "$h/src/lib.rs" "$w/joined.rs" <<'PY'
from pathlib import Path
import sys
count, probe, out = map(Path, sys.argv[1:])
s = probe.read_text()
start = s.index('#[inline(never)]\npub fn share_has_quorum')
end = s.index('impl Quorum<Digest', start)
out.write_text(s[:start]+count.read_text()+'\n'+s[end:])
PY
rc=$(rustup which rustc --toolchain 1.95.0)
flags=(--remap-path-prefix="$PWD/$w=/probe" --remap-path-prefix="$PWD=/repo" --crate-type=rlib -O -Coverflow-checks=yes)
for run in a b; do
    mkdir "$w/$run"
    "$rc" "${flags[@]}" -Ccodegen-units=8 --edition=2024 --crate-name=base "$h/base/src/lib.rs" -o "$w/$run/libbase.rlib"
    (cd "$w"
     "$rc" "${flags[@]}" -Ccodegen-units=6 -Crelocation-model=pie -Cllvm-args=-import-instr-limit=60 --edition=2021 --crate-name=vote_quorum_probe joined.rs --extern base="$run/libbase.rlib" -o "$run/libvote.rlib"
     cd "$run"
     ar x libvote.rlib)
done
