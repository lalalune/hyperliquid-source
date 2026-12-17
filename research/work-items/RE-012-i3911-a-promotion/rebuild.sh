#!/bin/bash
# Compile the edition 2021 admission unit as a library and retain it via ThinLTO.
set -eu
out=$(realpath "$1")
deps="$out/deps/release/deps"
test -e "$out/named/ip_semaphore.rs"
mkdir "$out/tree"
cp -r "$out/named/ip_semaphore" "$out/named/ip_semaphore.rs" "$out/tree/"
sed 's/^fn main()/pub fn retain()/' "$out/named/main.rs" >"$out/tree/ip_admission.rs"
cd "$out/tree"
echo 'fn main() { ip_admission::retain(); }' >probe.rs
args=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16
      -L "dependency=$deps" "--remap-path-prefix=$PWD=net_utils/src")
for lib in tokio rand rayon_core parking_lot chrono node115_base tikv_jemallocator observer; do
    files=("$deps"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
    args+=(--extern "$lib=${files[0]}")
done
"${args[@]}" --cfg 'feature="tokio-permits"' --crate-type=rlib -Clinker-plugin-lto "$PWD/ip_admission.rs"
"${args[@]}" -Clto=thin -Csave-temps --extern ip_admission=libip_admission.rlib probe.rs
