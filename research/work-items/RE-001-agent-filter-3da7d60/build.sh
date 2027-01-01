#!/bin/bash
set -euo pipefail
if [ "$#" -ne 0 ]; then
    echo "usage: $0 " >&2
    exit 2
fi
packet=$(cd "$(dirname "$0")" && pwd)
cd "$packet/../../.."
mkdir -p work
tmp=$(mktemp -d work/agent-filter.XXXXXXXX)
echo "$tmp"
mkdir "$tmp/slot"
cp -R research/work-items/RE-001-node115-l1shared-low-pending-prune/probe "$tmp/slot/"
cp "$packet/main.rs" "$tmp/slot/probe/src/main.rs"
cp "$packet/lib.rs" "$tmp/slot/probe/src/lib.rs"
for out in first second; do
    cargo +1.95.0 rustc --bin pending_prune --locked --offline --release -j5 \
        --manifest-path "$tmp/slot/probe/Cargo.toml" --target-dir "$tmp/$out" \
        -- -Ccodegen-units=16 -Clink-arg=-Wl,--emit-relocs >"$tmp/$out.log" 2>&1 ||
        { tail -20 "$tmp/$out.log" >&2; exit 1; }
done
