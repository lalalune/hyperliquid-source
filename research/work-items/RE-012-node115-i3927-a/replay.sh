#!/bin/bash
set -eu
p=research/work-items/RE-012-node115-i3927-a
mkdir -p work
tmp=$(mktemp -d work/i3927-a.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
export FIXTURE="$PWD/$tmp/replica_cmds"
export CARGO_TARGET_DIR="$PWD/work/i3927-a"
for action in build test; do
    cargo +1.95.0 "$action" --manifest-path "$p/Cargo.toml" --offline --locked -j2 -q
done
python3 "$p/compare.py" "$CARGO_TARGET_DIR/debug/startup-local-115" >"$tmp/actual"
cat "$tmp/actual"
diff -u "$p/offline.log" "$tmp/actual"
