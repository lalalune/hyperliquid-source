set -eu
p=research/work-items/RE-009-node115-rocksdb-checkpoint-properties
export CARGO_TARGET_DIR="$PWD/$1"
mkdir -p "$CARGO_TARGET_DIR"
export ROCKSDB_LIB_DIR="$CARGO_TARGET_DIR" SNAPPY_LIB_DIR="$CARGO_TARGET_DIR"
export RUSTFLAGS="-C save-temps"
cargo +1.95.0 rustc -j4 --release --offline --locked --manifest-path "$p/Cargo.toml" --config "profile.release.package.node115-rocksdb-checkpoint.codegen-units=16" -- -Clinker=/bin/true
rustc +1.95.0 --edition=2021 -O -Csymbol-mangling-version=v0 --crate-type=rlib \
    research/work-items/RE-005-node115-storage-snapshot-fold/harness/jem_shim.rs \
    -o "$CARGO_TARGET_DIR/libjem_shim.rlib"
rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes -Ccodegen-units=1 --crate-type=lib \
    --extern jem_shim="$CARGO_TARGET_DIR/libjem_shim.rlib" --emit=obj \
    "$(dirname "$0")/once.rs" -o "$CARGO_TARGET_DIR/once.o"
