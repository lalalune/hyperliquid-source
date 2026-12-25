set -eu
p=research/work-items/RE-009-i3910-b-root-dispatch
export CC=gcc-13 CARGO_BUILD_JOBS=4
vendor="$PWD/src/node115-risk-spot-keyed-refresh/vendor/rayon-1.10.0"
export RUSTFLAGS="-C link-arg=-Wl,--emit-relocs --remap-path-prefix=$PWD=. --remap-path-prefix=$vendor=/home/ubuntu/hl/code_Mainnet/z_vendor/rayon"
cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml" --target-dir "$1" -j 4
sha256sum "$1/release/storage-parallel"
