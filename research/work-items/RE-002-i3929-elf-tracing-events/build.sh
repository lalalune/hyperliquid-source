set -eu
for crate in h2-tracing-log alloy-trie jsonrpsee-itoa hyper-fork-tracing-log; do
  RUSTFLAGS="-C save-temps" cargo +1.95.0 build --offline --locked --release -j4 --manifest-path "research/work-items/RE-002-i3929-$crate-census/harness/Cargo.toml" --target-dir "work/$1/$crate"
done
