#!/bin/bash
set -euo pipefail
if [ "$#" -ne 0 ]; then
    echo "usage: $0 " >&2
    exit 2
fi
D=$(dirname "$0")
tmp=$(bash research/work-items/RE-001-agent-key-3be81e5/build.sh)
echo "$tmp"
lib="$tmp/slot/probe/src/lib.rs"
sed -i '
/^    fn hash<H/i\    #[inline]
/^    let until = now$/,/^    set.insert((pair.0, until));$/c\    defer(set, pair.0, now);
' "$lib"
cp "$lib" "$tmp/base.rs"
for variant in local defer; do
    cat "$tmp/base.rs" "$D/$variant.rs" >"$lib"
    for dir in first second; do
        if [[ "$variant" == local ]]; then
            cp "$tmp/$dir/release/pending_prune" "$tmp/$dir/schedule"
        else
            cp "$tmp/$dir/release/pending_prune" "$tmp/$dir/let"
        fi
        cargo +1.95.0 rustc --bin pending_prune --locked --offline --release -j5 \
            --manifest-path "$tmp/slot/probe/Cargo.toml" --target-dir "$tmp/$dir" \
            -- -Ccodegen-units=16 -Clink-arg=-Wl,--emit-relocs >"$tmp/$dir.$variant.log" 2>&1 ||
            { tail -20 "$tmp/$dir.$variant.log" >&2; exit 1; }
    done
done
