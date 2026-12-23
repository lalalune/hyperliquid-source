set -eu
lib=$1/release
p=$(dirname "$0")
for u in 16 4; do
    out=$2/$u
    mkdir -p "$out"
    rustc +1.95.0 -O --edition=2024 --crate-type=cdylib -Clto=thin -Csave-temps \
        -Ccodegen-units=$u -Coverflow-checks=yes --extern "tikv_jemallocator=$lib/libtikv_jemallocator.rlib" \
        -L "dependency=$lib/deps" "$p/tree.rs" --out-dir "$out"
done
