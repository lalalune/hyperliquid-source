set -eu
rustc -V
cargo -V
sha256sum src/node-runtime/{Cargo.lock,src/cli.rs,tests/interrupted_child.rs}
cargo test --offline --locked --manifest-path src/node-runtime/Cargo.toml --target-dir work/runtime --test interrupted_child --test profile_occurrences --test interrupted_count --test child_scope --test missing_root_chain -- --test-threads=1 --nocapture
