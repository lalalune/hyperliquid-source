set -eu
export CARGO_TARGET_DIR=$PWD/work/i11364/out
cd research/work-items/RE-001-node115-foundation-l1-map-serde-visitors/harness
RUSTFLAGS='-C link-arg=-Wl,--unresolved-symbols=ignore-all -C save-temps -C symbol-mangling-version=v0' cargo +1.95.0 build --locked --offline --release --target x86_64-unknown-linux-gnu
