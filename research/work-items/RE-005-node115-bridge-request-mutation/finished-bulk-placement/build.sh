set -euo pipefail
h=research/work-items/RE-002-node115-sysroot-residual-census/harnesses/rsc5_nearfix_t3
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
export CARGO_BUILD_JOBS=3
for dest in "$@"; do
    test ! -e "$dest"
    CARGO_TARGET_DIR="$dest" cargo +1.95.0 build --release --offline --locked \
      --target x86_64-unknown-linux-gnu --manifest-path "$h/Cargo.toml"
done
