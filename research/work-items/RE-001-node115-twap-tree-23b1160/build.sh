set -euo pipefail
src=$(dirname "$0")
base=research/work-items/RE-001-node115-twap-collector-2dafe60
out=$1
mkdir "$out"
for mode in shared control; do
    mkdir "$out/$mode"
    cp "$base"/{main,rows}.rs "$out/$mode/"
    if [[ $mode == shared ]]; then
        cat "$src/upstream.rs" >> "$out/$mode/rows.rs"
        cat "$src/consumer.rs" >> "$out/$mode/main.rs"
    fi
    (
        cd "$out/$mode"
        args=(+1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes)
        rustc "${args[@]}" --cfg shared --crate-type=rlib -Cembed-bitcode=yes rows.rs -o librows.rlib
        rustc "${args[@]}" --crate-type=cdylib -Clto=thin -Ccodegen-units=8 -Csave-temps \
            -Cllvm-args=-inline-threshold=250 -Clinker=true --extern rows=librows.rlib main.rs
    )
done
