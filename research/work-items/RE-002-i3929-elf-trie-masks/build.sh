set -eu
p=research/work-items/RE-002-i3929-alloy-trie-census/harness
src=$(echo "$HOME"/.cargo/registry/src/*/alloy-trie-0.9.5)
test -f "$src/src/proof/retainer.rs"
CFLAGS=-g0 RUSTFLAGS="-C save-temps --remap-path-prefix=$src=/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-trie" cargo +1.95.0 build --manifest-path "$p/Cargo.toml" --locked --offline --release -j3 --target-dir "$1"
