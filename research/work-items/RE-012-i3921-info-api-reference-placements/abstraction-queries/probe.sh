set -eu
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_TARGET_DIR=$PWD/work/info-abstraction
cargo build -q --offline --locked --manifest-path src/info-api/Cargo.toml
d=$CARGO_TARGET_DIR/debug/deps
rustc --edition=2021 "$(dirname "$0")/probe.rs" -L dependency="$d" --extern info_api="$CARGO_TARGET_DIR/debug/libinfo_api.rlib" --extern global_constants="$(echo "$d"/libglobal_constants-*.rlib)" -o "$CARGO_TARGET_DIR/probe"
"$CARGO_TARGET_DIR/probe"
