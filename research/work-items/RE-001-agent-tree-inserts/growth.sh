#!/bin/bash
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
cd "$packet/../../.."
mkdir -p work
tmp=$(mktemp -d work/agent-growth.XXXXXXXX)
echo "$tmp"
mkdir "$tmp/slot"
cp -R research/work-items/RE-001-node115-l1shared-low-pending-prune/probe "$tmp/slot/"
src="$tmp/slot/probe/src"
base="$packet/../RE-001-agent-maintenance-3be7fc0"
cp src/node115-base/src/cadence.rs "$src/"
sed '/^fn main() {/a\    black_box(pending_prune::prepare as *const ());' "$base/main.rs" >"$src/main.rs"
for out in first second exact; do
    cat "$base/lib.rs" "$packet/reserve.rs" >"$src/lib.rs"
    if [[ $out == exact ]]; then
        sed -i 's/v.reserve(count)/v.reserve_exact(count)/' "$src/lib.rs"
    fi
    cargo +1.95.0 rustc --bin pending_prune --locked --offline --release -j5 \
        --manifest-path "$tmp/slot/probe/Cargo.toml" --target-dir "$tmp/$out" \
        -- -Ccodegen-units=16 -Clink-arg=-Wl,--emit-relocs >"$tmp/$out.log" 2>&1 ||
        { tail -20 "$tmp/$out.log" >&2; exit 1; }
done
