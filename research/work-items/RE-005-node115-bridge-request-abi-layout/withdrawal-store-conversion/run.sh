set -eu
p=$(dirname "$0")
s=src/node115-bridge-request-abi
echo "bash $0"
rustc -Vv
cargo -V
readelf --version | head -1
python3 -c 'import sys, capstone; print(sys.version, capstone.__version__)'
sha256sum "$s"/Cargo.lock "$s"/src/*.rs "$s"/tests/*.rs
cargo fmt --manifest-path "$s/Cargo.toml" -- --check
for mode in '' --release; do
    cargo test --offline --locked --manifest-path "$s/Cargo.toml" $mode
done
python3 -Bu "$p/replay.py"
obj=$(mktemp work/bridge-store.XXXXXX)
trap 'rm -f "$obj"' EXIT
echo 'rustc --edition=2021 --crate-type=lib -O --emit=obj src/node115-bridge-request-abi/src/lib.rs -o TEMP'
rustc --edition=2021 --crate-type=lib -O --emit=obj "$s/src/lib.rs" -o "$obj"
nm -CS "$obj" | grep -E 'update_store|dying_next|driftsort_main'
