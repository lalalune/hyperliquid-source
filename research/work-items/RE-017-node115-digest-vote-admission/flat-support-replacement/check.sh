set -euo pipefail
p=$(dirname "$0")
d=src/node115-digest-vote-admission
rustc -V
python3 -V
readelf --version | head -1
python3 -B "$p/verify.py"
for mode in debug release; do
    flags=()
    if [[ $mode == release ]]; then flags+=(--release); fi
    cargo test --locked --offline --manifest-path "$d/Cargo.toml" "${flags[@]}" -- --test-threads=1
done
cargo clippy --locked --offline --manifest-path "$d/Cargo.toml" --all-targets -- -D warnings
