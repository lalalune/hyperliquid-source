set -euo pipefail
src=$(dirname "$0")
out=$1
mkdir "$out"
cp "$src"/{main,rows}.rs "$out/"
cd "$out"
args=(+1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes)
rustc "${args[@]}" --cfg shared --crate-type=rlib -Cembed-bitcode=yes rows.rs -o librows.rlib
for n in 250 220; do
    mkdir "$n"
    rustc "${args[@]}" --crate-type=cdylib -Clto=thin -Ccodegen-units=8 -Csave-temps \
        -Cllvm-args="-inline-threshold=$n" -Clinker=true --extern rows=librows.rlib \
        main.rs --out-dir "$n"
done
