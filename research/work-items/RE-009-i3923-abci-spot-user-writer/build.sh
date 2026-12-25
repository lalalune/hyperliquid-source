#!/usr/bin/env bash
# Run from the repository root. Build in a fresh directory directly under work/.
set -euo pipefail
packet=$(dirname "$0")
test "$#" = 1
test "$(dirname "$1")" = work
test ! -e "$1"
mkdir "$1"
cp "$packet/Cargo.toml.in" "$1/Cargo.toml"
cp "$packet/Cargo.lock" "$1/"
cp -R "$packet/src" "$1/"
cd "$1"
export CARGO_TARGET_DIR="$PWD/target" CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true RUST_TEST_THREADS=1
rustc +1.95.0 -vV
cargo +1.95.0 -V
RUSTFLAGS='--cap-lints allow' cargo +1.95.0 test --offline --locked -j1 -q
export RUSTFLAGS='-Csave-temps --cap-lints allow'
opts=(--offline --locked --release -j1 -q -- -Ccodegen-units=3 -Cllvm-args=-import-instr-limit=100)
cargo +1.95.0 rustc "${opts[@]}"
mkdir baseline
mv target/release/deps/spot_user_writer-*.spot_user_writer.*.rcgu.o baseline/
cargo +1.95.0 rustc "${opts[@]}" -Cpasses=lower-constant-intrinsics,codegenprepare
mkdir probe
mv target/release/deps/spot_user_writer-*.spot_user_writer.*.rcgu.o probe/
