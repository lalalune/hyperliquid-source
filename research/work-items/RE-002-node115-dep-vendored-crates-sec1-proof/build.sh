set -eu
p=$(dirname "$0")
out=work/sec1-build
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked -j2 \
    --manifest-path "$p/Cargo.toml" --target-dir "$out"
