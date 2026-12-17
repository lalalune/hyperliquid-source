set -eu
q=$(dirname "$0")
for dir in "$1"/{first,second}; do
    mkdir -p "$dir"
    d=$2/release/deps
    rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes -Ccodegen-units=16 -Cembed-bitcode=yes --crate-type rlib "$q/adapter.rs" --out-dir "$dir"
    rustc +1.95.0 --extern adapter="$dir/libadapter.rlib" -L dependency="$d" --extern tikv_jemallocator="$(ls "$d"/libtikv_jemallocator-*.rlib)" --edition=2024 -O -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin -Csave-temps "$q/probe.rs" --out-dir "$dir"
    "$dir/probe"
done
