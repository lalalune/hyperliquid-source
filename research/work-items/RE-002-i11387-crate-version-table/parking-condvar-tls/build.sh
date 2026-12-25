#!/bin/bash
set -eu
deps=$PWD/$1/release/deps
out=$PWD/$2
mkdir "$out"
ln -s "$PWD/$1/release" "$PWD/$1/workspace" "$out/"
for kind in bin cdylib; do
  mkdir "$out/$kind"
  cd "$out/$kind"
  rustc --crate-type="$kind" --edition=2021 -O -Coverflow-checks=yes -Clto=thin -Csave-temps -Ccodegen-units=16 -L dependency="$deps" --extern parking_lot="$(echo "$deps"/libparking_lot-*.rlib)" --crate-name probe - <<'RS'
#[export_name="probe_entry"]
pub fn main() {
    let mutex = std::hint::black_box(parking_lot::Mutex::new(1));
    parking_lot::Condvar::new().wait(&mut mutex.lock());
}
RS
done
