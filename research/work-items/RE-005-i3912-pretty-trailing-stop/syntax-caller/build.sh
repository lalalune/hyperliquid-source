set -eu
out=$1
mode=$2
target=x86_64-unknown-linux-gnu
cache=${CARGO_TARGET_DIR:-$out/deps}
dep=$cache/$target/release/deps
host=$cache/release/deps
mkdir "$out/$mode"
cp "$(dirname "$0")/../driver.rs" "$out/$mode"
sed -i '/fn main() {/a\    black_box(std::env::var_os::<String> as fn(String) -> _);' "$out/$mode/driver.rs"
rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target" -L "dependency=$dep" -Clto=thin -Csave-temps --crate-name tagged_arm_rmp \
 --extern "serde_json=$out/json/libserde_json.rlib" --extern "serde=$out/serde/libserde.rlib" \
 --extern tikv_jemallocator=$(echo "$dep"/libtikv_jemallocator-*.rlib) -L "dependency=$host" \
 --out-dir "$out/$mode" "$out/$mode/driver.rs" -Ccodegen-units=2 -Cllvm-args=-inlinehint-threshold=225
