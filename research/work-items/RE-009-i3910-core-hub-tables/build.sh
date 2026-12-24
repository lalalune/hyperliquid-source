set -eu
p=research/work-items/RE-009-node115-core-hub
export CARGO_TARGET_DIR="$PWD/$1"
mkdir -p "$CARGO_TARGET_DIR"
export ROCKSDB_LIB_DIR="$CARGO_TARGET_DIR" SNAPPY_LIB_DIR="$CARGO_TARGET_DIR"
export RUSTFLAGS="-C save-temps"
export RUSTC_WORKSPACE_WRAPPER="$PWD/$p/weight.sh"
cargo +1.95.0 rustc -j4 --release --offline --locked --manifest-path "$p/Cargo.toml" --bin core-hub -- -Clinker=/bin/true
