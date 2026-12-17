#!/bin/bash
set -eu
q=$(dirname "$0")
tmp=$(mktemp -d -p work)
for t in src/hl-node/target /tmp/node2; do
  cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test nonvalidator_startup --test gossip_override --test cli_and_workspace --test pending_child --test root_chain --target-dir "$t"
  dep="$t/debug/deps"
  rustc --edition 2024 "$q/caller.rs" -L dependency="$dep" \
    --extern hl_node="$(ls -t "$dep"/libhl_node-*.rlib | head -1)" \
    --extern node_runtime="$(ls -t "$dep"/libnode_runtime-*.rlib | head -1)" \
    -o "$tmp/$(basename "$t")"
done
python3 -B research/work-items/RE-012-node115-local-status-round/verify.py "$tmp/target" "$tmp/node2"
