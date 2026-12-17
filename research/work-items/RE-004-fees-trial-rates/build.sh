#!/usr/bin/env bash
set -eu
packet=$(cd "$(dirname "$0")" && pwd)
root=$(pwd)
flags=(+1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=4)
for name in trial-a trial-b trial-neg; do
    dir="$root/work/$name"
    mkdir -p "$dir"
    cd "$dir"
    extra=()
    if [[ $name == trial-neg ]]; then extra=(--cfg compact); fi
    rustc "${flags[@]}" --crate-type lib -Cembed-bitcode=yes "${extra[@]}" "$packet/ext.rs"
    rustc "${flags[@]}" --extern ext=libext.rlib -Clto=thin -Csave-temps "$packet/app.rs"
done
cd "$root/work/trial-a"
rustc "${flags[@]}" --extern ext=libext.rlib --test "$packet/app.rs" -o trial-tests
./trial-tests --test-threads=1
