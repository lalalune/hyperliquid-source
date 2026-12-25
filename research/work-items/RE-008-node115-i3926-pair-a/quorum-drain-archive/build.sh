set -eu
p=research/work-items/RE-008-node115-i3926-pair-a
w=$(bash "$p/quorum-frame-link/build.sh")
echo "$w"
rc=$(rustup which rustc --toolchain 1.95.0)
flags=(--remap-path-prefix="$PWD/$w=/probe" --remap-path-prefix="$PWD=/repo")
for run in a b; do
    (cd "$w"
     mkdir "$run/new"
     "$rc" "${flags[@]}" --crate-type=rlib -O -Coverflow-checks=yes -Ccodegen-units=6 \
        -Crelocation-model=pie -Cllvm-args=-import-instr-limit=80 --edition=2021 \
        --crate-name=vote_quorum_probe joined.rs --extern base="$run/libbase.rlib" -o "$run/new/libvote.rlib"
     cd "$run/new"
     ar x libvote.rlib)
done
"$rc" --edition=2021 --test -O "$p/tests.rs" --extern base="$w/a/libbase.rlib" \
    --extern vote_quorum_probe="$w/a/new/libvote.rlib" -L dependency="$w/a/new" -o "$w/tests"
