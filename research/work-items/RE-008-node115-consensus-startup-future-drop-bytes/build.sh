#!/usr/bin/env bash
# RE-008 #3926. Build the 0x2ac2bf0 / 0x2ca66b0 future drop probe and compare it with node #115.
# Nothing built is executed. Scratch output stays under work/.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$PWD/work"
tmp=$(mktemp -d "$PWD/work/startup-future-drop.XXXXXXXX")
rustc +1.95.0 -Vv
cargo +1.95.0 build --locked --offline --release -j4 --target-dir "$PWD/work/link-deps" \
    --manifest-path research/work-items/RE-008-node115-consensus-links-drop-bytes/Cargo.toml
deps=$PWD/work/link-deps/release/deps
alloc=("$deps"/libtikv_jemallocator-*.rlib)
test "${#alloc[@]}" = 1
# first/second: the probe. vec: Vec<u32> instead of Option<Vec<u32>>. nou16: without the u16 upvar.
for mode in first second vec nou16; do
    out=$tmp/$mode
    mkdir "$out"
    cp "$here/up.rs" "$here/probe.rs" "$out/"
    case $mode in
        vec) sed -i 's/pub type Ov = Option<Vec<u32>>;/pub type Ov = Vec<u32>;/;s/Some(vec!\[n as u32\])/vec![n as u32]/;s/else { None }/else { Vec::new() }/' "$out/probe.rs" ;;
        nou16) sed -i 's/, d: u16//;s/(c, d, e, f)/(c, e, f)/;s/, n as u16//' "$out/probe.rs" ;;
    esac
    (cd "$out" && rustc +1.95.0 --edition=2021 --crate-type=rlib -Copt-level=3 -Coverflow-checks=yes \
        -Clto=thin -Ccodegen-units=16 --crate-name up up.rs -o libup.rlib)
    (cd "$out" && rustc +1.95.0 --edition=2021 -Copt-level=3 -Ccodegen-units=16 -Coverflow-checks=yes \
        -Clto=thin -Cllvm-args=-threads=1 --crate-type=bin -Csave-temps --emit=link --crate-name=probe \
        -Crelocation-model=pie -Ldependency="$deps" --extern="tikv_jemallocator=$alloc" \
        --extern up=libup.rlib --cap-lints allow probe.rs)
done
python3 -B "$here/census.py" "$tmp" "$@"
