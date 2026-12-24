set -euo pipefail
src=$(dirname "$0")
out=$1
mkdir "$out"
cp "$src"/{main,rows}.rs "$out/"
cd "$out"
args=(+1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes)
for k in word addr wide; do
    mkdir "$k"
    rustc "${args[@]}" --cfg shared --cfg "$k" --crate-type=rlib -Cembed-bitcode=yes rows.rs -o "$k/librows.rlib"
    rustc "${args[@]}" --crate-type=cdylib -Clto=thin -Ccodegen-units=16 -Csave-temps \
        -Clinker=true --extern "rows=$k/librows.rlib" main.rs --out-dir "$k"
done
