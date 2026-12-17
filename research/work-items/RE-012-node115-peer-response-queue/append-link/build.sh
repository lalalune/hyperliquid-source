set -e
p=research/work-items/RE-002-node115-sysroot-residual-census/harnesses/rsc_c_sort1
for dir in "$@"; do
 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_TARGET_DIR="$dir" cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path "$p/Cargo.toml"
done
