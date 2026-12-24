set -euo pipefail
out=$1
mkdir "$out"
for mode in slice boxed control; do
    dir=$out/$mode
    mkdir "$dir"
    cp "$(dirname "$0")"/{main,rows}.rs "$dir"
    (
        cd "$dir"
        cfg=$mode
        extra=(-Cllvm-args=-consthoist-min-num-to-rebase=3)
        if [[ $mode == boxed ]]; then extra=(); fi
        if [[ $mode == control ]]; then cfg=boxed; fi
        flags=(+1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes
               "${extra[@]}" --cfg "$cfg")
        rustc "${flags[@]}" --cfg shared --cfg addr --crate-type=rlib -Cembed-bitcode=yes rows.rs -o librows.rlib
        rustc "${flags[@]}" --crate-type=cdylib -Clto=thin -Ccodegen-units=16 -Csave-temps \
            -Cllvm-args=-inline-threshold=250 -Clinker=true --extern rows=librows.rlib main.rs
    )
done
