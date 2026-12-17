set -euo pipefail
q=$(dirname "$0")
deps=$1/x86_64-unknown-linux-gnu/release/deps
d=$2
mkdir "$d"
flags=(+1.95.0 --edition=2021 -O -C overflow-checks=yes -C symbol-mangling-version=v0 --target x86_64-unknown-linux-gnu --out-dir "$d")
rustc "${flags[@]}" -C codegen-units=7 --crate-type rlib "$q/collect.rs"
rustc "${flags[@]}" -C lto=thin -C save-temps -L dependency="$deps" --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern collect="$d/libcollect.rlib" "$q/main.rs"
rustc "${flags[@]}" -C codegen-units=1 --crate-name collect --crate-type rlib "$q/linear.rs"
rustc "${flags[@]}" -C lto=thin -C save-temps -L dependency="$deps" --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern collect="$d/libcollect.rlib" "$q/driver.rs"
