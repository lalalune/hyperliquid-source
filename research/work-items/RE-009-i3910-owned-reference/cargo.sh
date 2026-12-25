set -euo pipefail
export CARGO_TARGET_DIR="$PWD/cargohub"
export JEMALLOC_OVERRIDE=$(realpath "$PWD"/deps/release/build/tikv-jemalloc-sys-*/out/build/lib/libjemalloc_pic.a)
export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--emit-relocs"
p="$REPO/research/work-items/RE-015-node115-db-hub-dir/harness"
cargo +1.95.0 build --manifest-path "$p/Cargo.toml" --locked --release --offline -j1
nm -S "$CARGO_TARGET_DIR"/release/app|grep '3hub7new_hub'|cut -c1-122
mkdir -p craw
(cd craw; ln -sf ../cargohub/release/deps/app-*.rcgu.o .)
python3 -B review.py hub=craw
