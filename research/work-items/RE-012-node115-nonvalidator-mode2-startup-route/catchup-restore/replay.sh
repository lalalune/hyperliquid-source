set -eu
rustc -V
cargo -V
python3 -V
sha256sum src/hl-node/{Cargo.lock,src/cli.rs,tests/gossip_checkpoint.rs} src/node-runtime/src/connections/{startup,evm_kvs,checkpoint}.rs
for t in src/hl-node/target /tmp/node2; do
  cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --target-dir "$t" --test gossip_checkpoint mode_two_keeps
  cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --target-dir "$t" --test nonvalidator_startup
done
