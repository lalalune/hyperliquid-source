set -eu
rustc -V
cargo -V
sha256sum src/node-runtime/{Cargo.lock,src/cli.rs,tests/profile_occurrences.rs}
cargo test --offline --locked --manifest-path src/node-runtime/Cargo.toml --target-dir work/runtime --test child_scope --test profile_occurrences -- --test-threads=1 --nocapture
