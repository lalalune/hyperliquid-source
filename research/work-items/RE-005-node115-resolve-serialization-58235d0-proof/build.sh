#!/bin/bash
set -eu
p=$(dirname "$0")
d=work/frame-build
mkdir -p "$d/src"
cp research/work-items/RE-005-node115-whole-serialization-proof/deps.lock "$d/Cargo.lock"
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
obj=$(mktemp -d "$d/obj.XXXXXX")
rustc +1.95.0 --version
rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps \
    -Ldependency="$deps" --extern tikv_jemallocator="${jem[0]}" --emit=obj --out-dir "$obj" "$p/wire.rs"
python3 "$p/verify.py" "$obj"
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes --test -Ldependency="$deps" \
    --extern tikv_jemallocator="${jem[0]}" "$p/wire.rs" -o "$obj/frame-tests"
"$obj/frame-tests" --test-threads=1
echo "RE-005 #3907 offline replay complete"
