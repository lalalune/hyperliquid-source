#!/bin/bash
set -eu
p=$(dirname "$0")
d=work/whole-serialization-build
mkdir -p "$d/src"
cp "$p/deps.lock" "$d/Cargo.lock"
cat >"$d/Cargo.toml" <<'TOML'
[workspace]
[package]
name="wire"
version="0.1.0"
edition="2021"
[dependencies]
tikv-jemallocator="=0.6.0"
[profile.release]
lto="thin"
overflow-checks=true
TOML
echo 'fn main() {}' >"$d/src/main.rs"
cargo +1.95.0 build --offline --locked --release -j2 --manifest-path "$d/Cargo.toml" --target-dir "$d/target"
deps="$d/target/release/deps"
jem=("$deps"/libtikv_jemallocator-*.rlib)
test "${#jem[@]}" = 1
r=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes)
rustc +1.95.0 --version
"${r[@]}" --crate-type=rlib -Cembed-bitcode=yes research/work-items/RE-005-i3929-serialization-encode-to-vec-and-u8x20/bincode_fork.rs -o "$d/libbincode_fork.rlib"
obj=$(mktemp -d "$d/obj.XXXXXX")
"${r[@]}" -Clto=thin -Csave-temps -Ldependency="$deps" --extern bincode_fork="$d/libbincode_fork.rlib" --extern tikv_jemallocator="${jem[0]}" --emit=obj --out-dir "$obj" "$p/wire.rs"
python3 "$p/derive.py" "$obj"
"${r[@]}" --crate-type=rlib --crate-name=bincode_model -Cembed-bitcode=yes -Ccodegen-units=1 "$obj/lib_vec.rs" -o "$obj/libbincode_model.rlib"
"${r[@]}" --crate-type=bin --crate-name=body -Clto=thin -Ccodegen-units=4 -Csave-temps --extern bincode_model="$obj/libbincode_model.rlib" --emit=obj --out-dir "$obj" "$obj/body.rs"
python3 "$p/verify.py" "$obj"
