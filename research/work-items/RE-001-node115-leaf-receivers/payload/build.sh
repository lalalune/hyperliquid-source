set -eu
root=$1
lib=$2/release
b=$root/blake3/release
p=$(dirname "$0")
w=$3
mkdir -p "$w"
flags=(rustc +1.95.0 --edition=2021 -Ccodegen-units=1 -O -Coverflow-checks=yes -Csave-temps -L "dependency=$b/deps" -L "dependency=$lib/deps" -L "dependency=$root" --extern "blake3=$b/libblake3.rlib" --extern "constructor=$root/libconstructor.rlib" --extern "alloy_primitives=$lib/liballoy_primitives.rlib" --out-dir "$w")
"${flags[@]}" --crate-type=lib --emit=link,obj "$p/label.rs"
"${flags[@]}" --crate-type=cdylib -Clto=thin --extern "label=$w/liblabel.rlib" "$p/outer.rs"
