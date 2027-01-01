#!/bin/bash
set -euo pipefail
if [ "$#" -ne 0 ]; then
    echo "usage: $0" >&2
    exit 2
fi
tmp=$(bash research/work-items/RE-001-agent-cursors-39094e0/build.sh)
echo "$tmp"
main="$tmp/slot/probe/src/main.rs"
sed -i '/^fn main() {$/a\    black_box(update as *const ());' "$main"
cat >> "$main" <<'RS'

#[inline(never)]
pub fn update(to: &mut BTreeSet<Address>, from: &mut BTreeSet<Address>) {
    to.append(from);
}
RS
for out in first second; do
    cp "$tmp/$out/release/pending_prune" "$tmp/$out/before"
    cargo +1.95.0 rustc --locked --offline --bin pending_prune --release -j5 \
        --manifest-path "$tmp/slot/probe/Cargo.toml" --target-dir "$tmp/$out" \
        -- -Ccodegen-units=5 -Clink-arg=-Wl,--emit-relocs >"$tmp/$out.append.log" 2>&1 ||
        { tail -20 "$tmp/$out.append.log" >&2; exit 1; }
    cp "$tmp/$out/release/pending_prune" "$tmp/$out/append"
done
sed -i '/^fn main() {$/a\    black_box(combine as *const ());' "$main"
cat >> "$main" <<'RS'

#[inline(never)]
pub fn combine(to: &mut BTreeSet<Address>, mut keys: Vec<Address>, _n: usize) {
    to.extend(keys.drain(..));
}
RS
for out in first second; do
    cargo +1.95.0 rustc --locked --offline --bin pending_prune --release -j5 \
        --manifest-path "$tmp/slot/probe/Cargo.toml" --target-dir "$tmp/$out" \
        -- -Ccodegen-units=5 -Clink-arg=-Wl,--emit-relocs >"$tmp/$out.drain.log" 2>&1 ||
        { tail -20 "$tmp/$out.drain.log" >&2; exit 1; }
    cp "$tmp/$out/release/pending_prune" "$tmp/$out/drain"
done
# Keep the drain link as a control and move only the unit-returning helper.
python3 - "$tmp/slot/probe/src" <<'PY'
from pathlib import Path
import sys

src = Path(sys.argv[1])
main = src / "main.rs"
lib = src / "lib.rs"
text = main.read_text()
start = text.index("fn trim(")
end = text.index("type Pending", start)
helper = text[start:end].replace("fn trim", "pub fn trim").replace(
    "&mut VecDeque", "&mut std::collections::VecDeque"
)
lib.write_text(lib.read_text() + helper)
main.write_text(text[:start] + text[end:] + "\nuse pending_prune::trim;\n")
PY
for out in first second; do
    cargo +1.95.0 rustc --locked --offline --bin pending_prune --release -j5 \
        --manifest-path "$tmp/slot/probe/Cargo.toml" --target-dir "$tmp/$out" \
        -- -Ccodegen-units=5 -Clink-arg=-Wl,--emit-relocs >"$tmp/$out.trim.log" 2>&1 ||
        { tail -20 "$tmp/$out.trim.log" >&2; exit 1; }
    cp "$tmp/$out/release/pending_prune" "$tmp/$out/trim"
done
# The predicate accepts every pair. Only iterator code generation is under test.
sed -i 's/for pair in links {/for pair in links.into_iter().filter(|_| true) {/' "$main"
for out in first second; do
    cargo +1.95.0 rustc --locked --offline --bin pending_prune --release -j5 \
        --manifest-path "$tmp/slot/probe/Cargo.toml" --target-dir "$tmp/$out" \
        -- -Ccodegen-units=5 -Clink-arg=-Wl,--emit-relocs >"$tmp/$out.pairs.log" 2>&1 ||
        { tail -20 "$tmp/$out.pairs.log" >&2; exit 1; }
    cp "$tmp/$out/release/pending_prune" "$tmp/$out/pairs"
done

# Rebuild pairs with the features from the prior jemalloc placement.
for out in first second; do
    cargo +1.95.0 rustc --locked --offline --bin pending_prune --release -j5 \
        --features tikv-jemallocator/stats,tikv-jemallocator/profiling \
        --manifest-path "$tmp/slot/probe/Cargo.toml" --target-dir "$tmp/$out" \
        -- -Ccodegen-units=5 -Clink-arg=-Wl,--emit-relocs >"$tmp/$out.profile.log" 2>&1 ||
        { tail -20 "$tmp/$out.profile.log" >&2; exit 1; }
    cp "$tmp/$out/release/pending_prune" "$tmp/$out/profile"
done
