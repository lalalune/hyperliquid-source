set -eu
q=research/work-items/RE-001-node115-alloc-keyset-filter-collect
CARGO_INCREMENTAL=0 RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0' \
cargo +1.95.0 build --release --locked --offline -j3 --manifest-path "$q/probe/Cargo.toml" --target-dir "${1:?}"
