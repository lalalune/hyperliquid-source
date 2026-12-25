set -eu
rustc -V
cargo -V
sha256sum src/node-runtime/{Cargo.lock,src/cli.rs,tests/root_eof.rs}
cargo test --locked --offline --manifest-path src/node-runtime/Cargo.toml --target-dir work/runtime --test root_eof -- --nocapture
