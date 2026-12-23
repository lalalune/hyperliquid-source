set -euo pipefail
d=$1
j=$2
flags=(+1.95.0 --edition=2021 -O -Coverflow-checks=yes -Csymbol-mangling-version=v0
       -Cembed-bitcode=yes -L dependency="$d" -L dependency="$j" -L dependency=.
       --extern serde=$(echo "$d"/libserde-*.rlib)
       --extern rmp_serde=$(echo "$d"/librmp_serde-*.rlib)
       --extern rmp=$(echo "$d"/librmp-*.rlib))
rustc "${flags[@]}" -Ccodegen-units=16 --crate-name base_l1map --crate-type rlib iter.rs
rustc "${flags[@]}" -Ccodegen-units=16 --crate-name app --crate-type rlib --extern base_l1map=libbase_l1map.rlib model.rs
flags+=(--crate-name out --extern app=libapp.rlib --extern tikv_jemallocator=$(echo "$j"/libtikv_jemallocator-*.rlib))
rustc "${flags[@]}" -Ccodegen-units=4 -Clto=thin -Csave-temps --emit=obj -Cllvm-args=-threads=2 main.rs
if [ "$3" = test ]; then
    rustc "${flags[@]}" --test -o probe-tests main.rs
    ./probe-tests --test-threads=1 --quiet
fi
