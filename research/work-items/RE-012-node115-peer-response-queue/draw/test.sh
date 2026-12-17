set -euo pipefail
src=src/node115-peer-queue
cargo fmt --manifest-path "$src/Cargo.toml" -- --check
for mode in debug release; do
    echo "$mode"
    flags=()
    if [[ $mode == release ]]; then flags+=(--release); fi
    cargo test --quiet --locked --offline --manifest-path "$src/Cargo.toml" "${flags[@]}" -- --test-threads=1 |
        sed -E '/^$/d; s/; finished in .*//'
done
