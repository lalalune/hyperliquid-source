set -eu
out=$1
mode=$2
shift 2
target=x86_64-unknown-linux-gnu
dep=$out/deps/$target/release/deps
host=$out/deps/release/deps
mkdir "$out/$mode"
cp "$out/ordinary/driver.rs" "$out/$mode"
rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target" -L "dependency=$dep" -Clto=thin -Csave-temps --crate-name tagged_arm_rmp \
 --extern "serde_json=$out/json/libserde_json.rlib" --extern "serde=$out/serde/libserde.rlib" \
 --extern tikv_jemallocator=$(echo "$dep"/libtikv_jemallocator-*.rlib) -L "dependency=$host" \
 --out-dir "$out/$mode" "$out/$mode/driver.rs" -Ccodegen-units=2 -Cllvm-args=-inlinehint-threshold=225 "$@"
objdump -d "$out/$mode/tagged_arm_rmp" |grep -B1 'call .*getenv0B9_'|head
