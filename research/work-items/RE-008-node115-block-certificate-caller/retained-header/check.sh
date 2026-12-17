set -eu
d=$(dirname "$0")
c=src/node115-certificate-caller
rustc -Vv
cargo -V
sha256sum "$c"/Cargo.lock "$c"/{src,tests}/retained.rs
python3 -B "$d/trace_header.py"
export CARGO_TARGET_DIR="$PWD/work/i3926-build"
for mode in '' --release; do
    cargo test --locked --offline --quiet $mode --manifest-path "$c/Cargo.toml"
done
sha256sum artifacts/node/115/hl-node
