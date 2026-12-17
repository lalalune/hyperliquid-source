set -eu
packet=$(dirname "$0")
d=$1
out=$2
mkdir -p "$out"
echo 'fn main(){bridge::force()}' > "$out/driver.rs"
flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes -C codegen-units=2 -C save-temps --out-dir "$out" -L "dependency=$d")
rustc +1.95.0 --crate-name owned --crate-type rlib "${flags[@]}" -C relocation-model=pic -C embed-bitcode=yes --extern "node115_base=$(echo "$d"/libnode115_base-*.rlib)" --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$packet/owned.rs"
echo '#[inline(never)] pub fn force(){owned::retain()}' > "$out/bridge.rs"
rustc +1.95.0 --crate-name bridge --crate-type rlib "${flags[@]}" -C relocation-model=pic -C embed-bitcode=yes --extern "owned=$out/libowned.rlib" "$out/bridge.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C relocation-model=pic -C lto=thin --extern "bridge=$out/libbridge.rlib" -L "dependency=$out" "$out/driver.rs"
