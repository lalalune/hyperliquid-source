#!/bin/bash
set -euo pipefail
D=research/work-items/RE-001-agent-cleanup-39052e0
tmp=$(bash "$D/../RE-001-agent-tree-inserts/rehash.sh" --allocator)
echo "$tmp" >&2
src="$tmp/slot/probe/src/main.rs"
sed -i '/^fn main() {/a\    black_box(bound::<Address> as *const ());\n    black_box(bound::<(Address, Address)> as *const ());' "$src"
cat >>"$src" <<'RS'

#[inline(never)]
fn bound<T: Ord + Copy>(s: &BTreeSet<T>, k: &T) {
    black_box(s.range(k..).last());
}
RS
for out in first second; do
    cp "$tmp/$out/release/pending_prune" "$tmp/$out/control"
    cargo +1.95.0 rustc --bin pending_prune --locked --offline --release -j5 \
        --manifest-path "$tmp/slot/probe/Cargo.toml" --target-dir "$tmp/$out" \
        -- -Ccodegen-units=6 -Clink-arg=-Wl,--emit-relocs >"$tmp/$out.range.log" 2>&1 ||
        { tail -20 "$tmp/$out.range.log" >&2; exit 1; }
done
python3 -B "$D/joint.py" "$tmp" "$@"
