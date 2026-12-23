set -eu
rustc -V
cargo -V
sha256sum src/node-runtime/{Cargo.lock,src/cli.rs,tests/end_options.rs}
cargo test --offline --locked --manifest-path src/node-runtime/Cargo.toml --target-dir work/runtime --test end_options --test root_long_miss --test missing_root_chain --test interrupted_child -- --test-threads=1 --nocapture
