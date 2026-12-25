# SPDX-License-Identifier: MIT
set -eu
w=$1
h=research/work-items/RE-008-node115-vote-quorum-variants/harness
rc=$(rustup which rustc --toolchain 1.95.0)
flags=(--remap-path-prefix="$PWD/$w=/probe" --remap-path-prefix="$PWD=/repo" -O -Coverflow-checks=yes)
for run in a b; do
    f="$w/$run/four"
    mkdir "$f"
    "$rc" "${flags[@]}" --crate-type=rlib -Ccodegen-units=4 --edition=2024 --crate-name=base "$h/base/src/lib.rs" -o "$f/libbase.rlib"
    (cd "$w"
     "$rc" "${flags[@]}" -Ccodegen-units=6 -Crelocation-model=pie -Cllvm-args=-import-instr-limit=80 --edition=2021 --crate-name=vote_quorum_probe grow.rs --extern base="$run/four/libbase.rlib" --crate-type=staticlib -Clto=thin -o "$run/four/libvote.a")
done
