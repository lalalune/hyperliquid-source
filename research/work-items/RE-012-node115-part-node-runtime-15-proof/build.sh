#!/usr/bin/env bash
set -euo pipefail
w=$1/objects
mkdir -p "$1"
mkdir "$w"
cargo +1.95.0 build --manifest-path src/node115-risk-spot-keyed-refresh/Cargo.toml -p tikv-jemallocator --target-dir "$1/deps" --locked --offline --release -j2
r=(rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes --out-dir "$w")
d=research/work-items/RE-009-node115-checkpoint-listing
a=("$1"/deps/release/deps/libtikv_jemallocator-*.rlib)
rustc +1.95.0 --edition=2018 -Copt-level=3 -Coverflow-checks=yes --out-dir "$w" --crate-name anyhow --crate-type lib -Clinker-plugin-lto --cfg 'feature="std"' src/node115-base/vendor/anyhow-1.0.86/src/lib.rs
RUSTC_BOOTSTRAP=checkpoint_listing "${r[@]}" --crate-name checkpoint_listing --crate-type lib -Clinker-plugin-lto -Zshare-generics=yes "$d/sorted.rs"
"${r[@]}" --crate-name node115_startup_admission --crate-type lib -Clinker-plugin-lto src/node115-startup-admission/src/lib.rs
cp src/node115-startup-sorted-admission/src/collect.rs "$w/"
sed -e "s/collections::BTreeSet, //" -e "/^use anyhow/i include!(\"collect.rs\");" -e "/^fn directories/,/^}/c fn directories(dir: &str) -> Result<BTreeSet<String>> { Ok(collect_sorted_paths(View::Directories, rows(dir)?)) }" -e "/^fn non_directories/,/^}/c fn non_directories(dir: &str) -> Result<BTreeSet<String>> { Ok(collect_sorted_paths(View::NonDirectories, rows(dir)?)) }" "$d/main.rs" > "$w/main.rs"
"${r[@]}" --crate-name checkpoint_listing -Csave-temps -Cllvm-args=-import-instr-limit=30 -Clto=thin -Cllvm-args=-inline-threshold=210 -L "dependency=$1/deps/release/deps" --extern "tikv_jemallocator=${a[0]}" --extern "checkpoint_listing=$w/libcheckpoint_listing.rlib" --extern "anyhow=$w/libanyhow.rlib" --extern "node115_startup_admission=$w/libnode115_startup_admission.rlib" "$w/main.rs"
