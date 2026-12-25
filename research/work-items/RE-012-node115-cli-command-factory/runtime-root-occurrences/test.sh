set -eu
rustc -V
cargo -V
sha256sum src/node-runtime/{Cargo.lock,src/cli.rs,tests/root_occurrences.rs}
cargo test --offline --locked --manifest-path src/node-runtime/Cargo.toml --target-dir work/runtime --test root_occurrences --test root_long_miss --test end_options --test interrupted_child --test missing_root_chain -- --test-threads=1
