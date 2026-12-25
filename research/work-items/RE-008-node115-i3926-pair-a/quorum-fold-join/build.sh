set -eu
y=$(dirname "$0")
p=$(dirname "$y")
w=$1
python3 "$y/join.py" "$w"
rc=$(rustup which rustc --toolchain 1.95.0)
flags=(--remap-path-prefix="$PWD/$w=/probe" --remap-path-prefix="$PWD=/repo" --crate-type=rlib -O -Coverflow-checks=yes -Crelocation-model=pie)
for variant in total selected; do
    units=4
    threshold=225
    if [ "$variant" = selected ]; then units=8; threshold=160; fi
    for run in a b; do
        (cd "$w"
         d="$run/$variant"
         mkdir "$d"
         "$rc" "${flags[@]}" -Ccodegen-units="$units" -Cllvm-args=-inline-threshold="$threshold" \
             -Cllvm-args=-import-instr-limit=100 --edition=2024 --crate-name=base "$variant.rs" -o "$d/libbase.rlib"
         "$rc" "${flags[@]}" -Ccodegen-units=6 -Cllvm-args=-import-instr-limit=80 --edition=2021 \
             --crate-name=vote_quorum_probe weighted.rs --extern base="$d/libbase.rlib" -o "$d/libvote.rlib"
         cd "$d"
         ar x libbase.rlib
         ar x libvote.rlib)
    done
    d="$w/a/$variant"
    "$rc" --edition=2021 --test -O "$p/quorum-weight-join/cases.rs" --extern base="$d/libbase.rlib" \
        --extern vote_quorum_probe="$d/libvote.rlib" -L dependency="$d" -o "$d/cases"
done
