set -eu
p=$(dirname "$0")
sha256sum src/node-runtime/tests/cross_options.rs
bash "$p/../runtime-root-occurrences/test.sh"
cargo test --offline --locked --manifest-path src/node-runtime/Cargo.toml --target-dir work/runtime --test interrupted_count --test cross_options --no-fail-fast -- --test-threads=1
