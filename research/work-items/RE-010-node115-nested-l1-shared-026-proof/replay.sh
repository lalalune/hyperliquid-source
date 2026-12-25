#!/bin/bash
set -eu
p=$(dirname "$0")
d=work/026cargo
echo "RE-010 #3914 node115 nested-l1-shared-026 | bash $p/replay.sh"
python3 "$p/verify.py"
rustc +1.95.0 --version
cargo +1.95.0 build --quiet --offline --locked -j2 --manifest-path src/node115-event-context-id/Cargo.toml --target-dir "$d"
rustc +1.95.0 --edition=2021 "$p/probe.rs" -L "dependency=$d/debug/deps" \
  --extern "node115_event_context_id=$d/debug/libnode115_event_context_id.rlib" -o "$d/probe"
"$d/probe"
