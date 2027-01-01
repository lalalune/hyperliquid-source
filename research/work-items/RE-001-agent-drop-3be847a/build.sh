#!/bin/bash
set -euo pipefail
if [ "$#" -ne 0 ]; then
    echo "usage: $0 " >&2
    exit 2
fi
tmp=$(bash research/work-items/RE-001-agent-defer-3be8210/build.sh)
echo "$tmp"
main="$tmp/slot/probe/src/main.rs"
sed -i '/^    pending_prune::drain(agents);$/d; /^    pending_prune::drain(main);$/d' "$main"
build() {
    for out in first second; do
        cp "$tmp/$out/release/pending_prune" "$tmp/$out/$1"
        cargo +1.95.0 rustc --bin pending_prune --locked --offline --release -j5 \
            --manifest-path "$tmp/slot/probe/Cargo.toml" --target-dir "$tmp/$out" \
            -- -Ccodegen-units=16 -Clink-arg=-Wl,--emit-relocs >"$tmp/$out.$1.log" 2>&1 ||
            { tail -20 "$tmp/$out.$1.log" >&2; exit 1; }
    done
}
build explicit
sed -i '/^fn main() {$/a\    black_box(clean as *const ());' "$main"
cat >> "$main" <<'RS'

#[inline(never)]
pub fn clean(v: BTreeSet<Address>) {
    drop(v.into_iter());
}
RS
build implicit
