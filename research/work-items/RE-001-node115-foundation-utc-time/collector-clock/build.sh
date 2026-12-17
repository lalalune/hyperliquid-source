set -eu
p=$(dirname "$0")
t=$1
export CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_TARGET_DIR="$t"
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS="$2"
cargo build --offline --locked --manifest-path src/node115-base/Cargo.toml --lib --release
rustc --edition=2024 -O -Csave-temps -Clto=thin -Coverflow-checks=yes --crate-type=bin --out-dir "$t" -L dependency="$t/release/deps" --extern node115_base="$t/release/libnode115_base.rlib" "$p/probe.rs"
