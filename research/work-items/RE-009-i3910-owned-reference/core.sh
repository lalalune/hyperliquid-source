set -euo pipefail
repo="$REPO"
base=$PWD
python3 -B prepare.py "$repo" "$base/repro"
p=$base/repro/research/work-items/RE-009-node115-core-open
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RUSTUP_TOOLCHAIN=1.95.0
mkdir -p "$base/native"
ar rcs "$base/native/librocksdb.a"
export ROCKSDB_LIB_DIR="$base/native" LIBCLANG_PATH=${LIBCLANG_PATH:-/usr/lib/llvm-18/lib}
export OPEN_PROFILE=separate RUSTC_WRAPPER="$p/open-build.sh"
export CARGO_TARGET_DIR="$base/core" RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
export JEMALLOC_OVERRIDE=$(realpath "$base"/deps/release/build/tikv-jemalloc-sys-*/out/build/lib/libjemalloc_pic.a)
cd "$p"
cargo +1.95.0 rustc --bin core-open --locked --offline --release -- -Ccodegen-units=2
sha256sum "$CARGO_TARGET_DIR"/release/core-open
