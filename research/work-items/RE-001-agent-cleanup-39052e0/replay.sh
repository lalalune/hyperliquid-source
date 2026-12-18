#!/bin/bash
set -euo pipefail
D=research/work-items/RE-001-agent-cleanup-39052e0
tmp=$(bash "$D/../RE-001-agent-tree-inserts/rehash.sh" --allocator)
echo "$tmp" >&2
for out in first second; do
    cp "$tmp/$out/release/pending_prune" "$tmp/$out/control"
    cargo +1.95.0 rustc --bin pending_prune --locked --offline --release -j5 \
        --manifest-path "$tmp/slot/probe/Cargo.toml" --target-dir "$tmp/$out" \
        -- -Ccodegen-units=5 -Clink-arg=-Wl,--emit-relocs >"$tmp/$out.cleanup.log" 2>&1 ||
        { tail -20 "$tmp/$out.cleanup.log" >&2; exit 1; }
done
python3 -B "$D/cleanup.py" "$tmp" "$@"
