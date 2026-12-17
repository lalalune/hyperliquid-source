#!/bin/bash
set -eu
p=$(dirname "$0")
d=work/resolve-serialization-5823210
mkdir -p "$d/src"
cp "$p/../RE-005-node115-whole-serialization-proof/deps.lock" "$d/Cargo.lock"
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
"${r[@]}" --crate-type=rlib -Cembed-bitcode=yes "$p/bincode_fork.rs" -o "$d/libbincode_fork.rlib"
obj=$(mktemp -d "$d/obj.XXXXXX")
"${r[@]}" -Ccodegen-units=2 -Clto=thin -Cllvm-args=-inline-threshold=1000 -Csave-temps -Ldependency="$deps" --extern bincode_fork="$d/libbincode_fork.rlib" --extern tikv_jemallocator="${jem[0]}" --emit=obj --out-dir "$obj" "$p/wire.rs"
python3 "$p/verify.py" "$obj"
