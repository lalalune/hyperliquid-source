#!/bin/bash
set -eu
packet=$(dirname "$0")
build=work/alloy-trie-115-probe
mkdir -p "$build/src"
cp research/work-items/RE-002-i3929-alloy-trie-census/harness/Cargo.{toml,lock} "$build/"
sed "6r $packet/probe.rs" research/work-items/RE-002-i3929-alloy-trie-census/harness/src/main.rs > "$build/src/main.rs"
cd "$build"
echo '57f248fe15c5ae5dcf3a25a412d4e56584f4bbc87ecc8a6b228fe9e24da00aba  src/main.rs
3d692d0a4545cc542eeb3442a4cc92c27c5f4ff9cb8ded56ffa08fa4c9eef89b  Cargo.lock
9bd4df23d086da061f1cd8806bd9408a7fb9364c3c2ac2ed22c1a60b2dcbffc8  Cargo.toml' | sha256sum -c -
rustc +1.95.0 -V
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked -j2
