#!/usr/bin/env bash
set -euo pipefail
here=$(dirname "$0")
q=research/work-items/RE-009-node115-file-utils
out=$(realpath -m "$1")
mkdir "$out"
cp -r "$q"/{app,base,Cargo.lock,Cargo.toml} "$out/"
sed -i "s|../../../src/|$PWD/src/|g" "$out/Cargo.toml"
sed -e '1,3d;s/backend::remove/base::fu::remove_file_if_exists/;s/#\[no_mangle\]/#[unsafe(no_mangle)]/' "$here/../worker.rs" >>"$out/app/src/main.rs"
sed -i '/fn main() {/a\    std::hint::black_box(retain()); std::hint::black_box(optional());' "$out/app/src/main.rs"
printf '\n[profile.release.package.app]\ncodegen-units = 1\n' >>"$out/Cargo.toml"
CARGO_TARGET_DIR="$out/target" RUSTFLAGS="-C save-temps" cargo +1.95.0 build --offline --locked --release -j4 --manifest-path "$out/Cargo.toml"
