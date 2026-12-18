#!/bin/bash
set -euo pipefail
D=research/work-items/RE-001-agent-tree-inserts
tmp=$(mktemp -d work/vacant-link.XXXXXXXX)
echo "$tmp"
mkdir "$tmp/slot"
cp -R research/work-items/RE-001-node115-l1shared-low-pending-prune/probe "$tmp/slot/"
src="$tmp/slot/probe/src"
printf "\n[profile.release.package.pending_prune]\nopt-level=3\ncodegen-units=2\n" >>"$tmp/slot/probe/Cargo.toml"
base="$D/../RE-001-agent-maintenance-3be7fc0"
cp src/node115-base/src/cadence.rs "$src/"
sed '/^fn main() {/a\    black_box(pending_prune::prepare as *const ());\n    black_box(pending_prune::stage as *const ());' "$base/main.rs" >"$src/main.rs"
cat "$base/lib.rs" "$D/reserve.rs" "$D/stage.rs" >"$src/lib.rs"
for out in first second; do
    cargo +1.95.0 rustc --bin pending_prune --locked --offline --release -j5 \
        --manifest-path "$tmp/slot/probe/Cargo.toml" --target-dir "$tmp/$out" \
        -- -Ccodegen-units=16 -Clink-arg=-Wl,--emit-relocs >"$tmp/$out.log" 2>&1 ||
        { tail -20 "$tmp/$out.log" >&2; exit 1; }
done
