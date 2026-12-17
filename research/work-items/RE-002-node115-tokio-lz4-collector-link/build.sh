set -eu
p=$(dirname "$0")
deps=$1
out=$2
mkdir -p "$out"
set -- "$deps"/libtikv_jemallocator-*.rlib
test "$#" -eq 1
rustc +1.95.0 --edition=2024 --crate-type=rlib --crate-name drain \
   -Clinker-plugin-lto -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=48 \
   --emit=link --out-dir "$out" -L "dependency=$deps" \
   --extern "tikv_jemallocator=$1" "$p/probe.rs"
rustc +1.95.0 --edition=2024 --crate-type=bin --crate-name transport \
   -Copt-level=3 -Csave-temps -Clto=thin -Coverflow-checks=yes -Ccodegen-units=8 \
   --emit=link --out-dir "$out" -L "dependency=$deps" \
   --extern "drain=$out/libdrain.rlib" "$p/main.rs"
rustc +1.95.0 --edition=2024 --test -Copt-level=3 -Coverflow-checks=yes -Clto=thin \
   -L "dependency=$deps" --extern "tikv_jemallocator=$1" \
   "$p/probe.rs" -o "$out/synthetic-tests"
"$out/synthetic-tests" --test-threads=1
