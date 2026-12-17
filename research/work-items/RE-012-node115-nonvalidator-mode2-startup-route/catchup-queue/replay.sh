#!/bin/bash
set -eu
q=$(dirname "$0")
rustc -V
cargo -V
python3 -V
sha256sum src/hl-node/{Cargo.lock,src/cli.rs,tests/nonvalidator_startup.rs} src/node-runtime/src/peer_sync{.rs,/candidates.rs}
python3 -B "$q/trace.py" | diff - "$q/trace.log"
tmp=$(mktemp -d -p work)
for t in src/hl-node/target /tmp/node2; do
  cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test nonvalidator_startup --test gossip_override --test cli_and_workspace --test pending_child --test root_chain --target-dir "$t"
  dep="$t/debug/deps"
  rustc --edition 2024 "$q/check.rs" -L dependency="$dep" \
    --extern hl_node="$(ls -t "$dep"/libhl_node-*.rlib | head -1)" \
    --extern node_runtime="$(ls -t "$dep"/libnode_runtime-*.rlib | head -1)" \
    -o "$tmp/$(basename "$t")"
  "$tmp/$(basename "$t")"
done
cargo test --offline --locked --manifest-path src/node-runtime/Cargo.toml --test gossip_candidates
