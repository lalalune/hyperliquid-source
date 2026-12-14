set -eu
packet=$(dirname "$0")
d=$1
out=$2
mkdir -p "$out"
flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes -C codegen-units=16 -C save-temps --out-dir "$out" -L "dependency=$d")
echo 'fn main(){ values::retain() }' > "$out/driver.rs"
rustc +1.95.0 --crate-name values --crate-type rlib "${flags[@]}" -C relocation-model=pic -C embed-bitcode=yes --extern "node115_base=$(echo "$d"/libnode115_base-*.rlib)" --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$packet/layouts.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin --extern "values=$out/libvalues.rlib" -L "dependency=$out" "$out/driver.rs"
