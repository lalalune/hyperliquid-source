set -eu
lib=$1/release
p=$(dirname "$0")
for units in 16 4 joined; do
 flags=(--cfg split -Ccodegen-units="$units")
 if [[ "$units" = joined ]]; then flags=(-Ccodegen-units=16); fi
 out=$2/$units
 mkdir -p "$out"
 rustc +1.95.0 --edition=2024 -O --crate-type=cdylib -Clto=thin -Csave-temps \
     "${flags[@]}" -Coverflow-checks=yes -Cllvm-args=-inline-threshold=225 \
     --extern "tikv_jemallocator=$lib/libtikv_jemallocator.rlib" \
     -L "dependency=$lib/deps" "$p/slot.rs" --out-dir "$out"
done
for units in 4 2; do
    out=$2/rows-$units
    mkdir -p "$out"
    rustc +1.95.0 --edition=2024 -O --crate-type=cdylib -Clto=thin -Csave-temps \
        -Ccodegen-units="$units" -Coverflow-checks=yes -Cllvm-args=-inline-threshold=250 \
        --cfg slice --cfg item --extern "tikv_jemallocator=$lib/libtikv_jemallocator.rlib" \
        -L "dependency=$lib/deps" "$p/row.rs" --out-dir "$out"
done
