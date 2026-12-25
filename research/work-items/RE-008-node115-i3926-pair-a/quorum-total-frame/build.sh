# MIT. Run after quorum-selection-callees/build.sh.
set -eu
w=$1
p=$(dirname "$(dirname "$0")")
rc=$(rustup which rustc --toolchain 1.95.0)
flags=(--remap-path-prefix="$PWD/$w=/probe" --remap-path-prefix="$PWD=/repo" --crate-type=rlib -O -Coverflow-checks=yes -Crelocation-model=pie)
cp "$w/total.rs" "$w/stamp.rs"
cat >> "$w/stamp.rs" <<'RS'

pub fn pop_stamp(x: &mut VecDeque<(Address, Time)>) -> Option<(Address, Time)> {
    x.pop_front()
}
RS
for run in a b; do
    (cd "$w"
     d="$run/stamp"
     mkdir "$d"
     "$rc" "${flags[@]}" -Ccodegen-units=4 -Cllvm-args=-inline-threshold=225 \
        -Cllvm-args=-import-instr-limit=100 --edition=2024 --crate-name=base stamp.rs -o "$d/libbase.rlib"
     "$rc" "${flags[@]}" -Ccodegen-units=6 -Cllvm-args=-import-instr-limit=80 --edition=2021 \
        --crate-name=vote_quorum_probe weighted.rs --extern base="$d/libbase.rlib" -o "$d/libvote.rlib"
     cd "$d"
     ar x libbase.rlib
     ar x libvote.rlib)
done
d="$w/a/stamp"
"$rc" --edition=2021 --test -O "$p/quorum-weight-join/cases.rs" --extern base="$d/libbase.rlib" \
    --extern vote_quorum_probe="$d/libvote.rlib" -L dependency="$d" -o "$d/cases"
"$d/cases" --test-threads=1
