set -eu
root=$(dirname "$0")
mkdir "$1"
bash "$root/sequence.sh" "$1/seq"
cargo +1.95.0 build -j4 --release --offline --locked --target x86_64-unknown-linux-gnu \
    --target-dir "$1/deps" --manifest-path research/work-items/RE-001-node115-foundation-json-evm-user-rows/Cargo.toml
bash "$root/json.sh" "$1/json" "$1/deps"
bash research/work-items/RE-001-node115-foundation-block-hash-reader/deps.sh "$1/alloy"
bash "$root/json.sh" "$1/fixed" "$1/alloy" "$1/deps"
