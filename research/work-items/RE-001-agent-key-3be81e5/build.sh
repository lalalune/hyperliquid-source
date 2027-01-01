#!/bin/bash
set -euo pipefail
if [ "$#" -ne 0 ]; then
    echo "usage: $0 " >&2
    exit 2
fi
D=$(dirname "$0")
tmp=$(bash research/work-items/RE-001-agent-tree-inserts/rehash.sh --allocator)
echo "$tmp"
src="$tmp/slot/probe/src"
cat "$D/schedule.rs" >> "$src/lib.rs"
sed -i '
/^fn main() {/a\    black_box(bound::<Address> as *const ());\n    black_box(bound::<(Address, Address)> as *const ());
/^    for (agent, user) in links {/,/^    }$/c\    for pair in links {\n        pending_prune::schedule(\&mut t.pending, pair, now);\n    }
s/drop(agents.into_iter());/pending_prune::drain(agents);/
s/drop(main.into_iter());/pending_prune::drain(main);/
' "$src/main.rs"
cat >> "$src/main.rs" <<'RS'

#[inline(never)]
fn bound<T: Ord + Copy>(s: &BTreeSet<T>, k: &T) {
    black_box(s.range(k..).last());
}
RS
for out in first second; do
    cp "$tmp/$out/release/pending_prune" "$tmp/$out/control"
    cargo +1.95.0 rustc --bin pending_prune --locked --offline --release -j5 \
        --manifest-path "$tmp/slot/probe/Cargo.toml" --target-dir "$tmp/$out" \
        -- -Ccodegen-units=16 -Clink-arg=-Wl,--emit-relocs >"$tmp/$out.schedule.log" 2>&1 ||
        { tail -20 "$tmp/$out.schedule.log" >&2; exit 1; }
done
