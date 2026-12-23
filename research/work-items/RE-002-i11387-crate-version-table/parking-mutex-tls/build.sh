#!/bin/bash
set -eu
out=$PWD/$1
mkdir "$out"
mkdir "$out/workspace"
ln -s "$PWD"/src/hl-node/{src,vendor,tests,build.rs} "$out/workspace/"
sed "s|\"\.\./|\"$PWD/src/|g" src/hl-node/Cargo.toml >"$out/workspace/Cargo.toml"
cp src/hl-node/Cargo.lock "$out/workspace/"
cargo metadata --manifest-path "$out/workspace/Cargo.toml" --offline --format-version=1 >/dev/null
echo "5f300e72eed055dd3b1e304a2e9828126df6480c78d717d00f50b02699521b4a  $out/workspace/Cargo.lock" | sha256sum -c -
CARGO_PROFILE_RELEASE_LTO=thin cargo build --offline --locked --manifest-path "$out/workspace/Cargo.toml" -p parking_lot --release --lib --target-dir "$out" -j2
deps=$out/release/deps
for kind in bin cdylib; do
  mkdir "$out/$kind"
  cd "$out/$kind"
  rustc --crate-type="$kind" --edition=2021 -O -Coverflow-checks=yes -Clto=thin -Csave-temps -Ccodegen-units=16 -L dependency="$deps" --extern parking_lot="$(echo "$deps"/libparking_lot-*.rlib)" --crate-name probe - <<'RS'
#[export_name="probe_entry"]
pub fn main() {
    let mutex = std::hint::black_box(parking_lot::Mutex::new(1));
    std::hint::black_box(*mutex.lock());
}
RS
done
