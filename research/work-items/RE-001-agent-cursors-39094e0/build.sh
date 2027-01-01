#!/bin/bash
set -euo pipefail
if [ "$#" -ne 0 ]; then
    echo "usage: $0 " >&2
    exit 2
fi
tmp=$(bash research/work-items/RE-001-agent-drop-3be847a/build.sh)
echo "$tmp"
src="$tmp/slot/probe/src/main.rs"
python3 - "$src" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
src = path.read_text()
start = src.index('#[inline(never)]\npub fn maintain(')
end = src.index('#[inline(never)]\nfn get(', start)
path.write_text(src[:start] + 'mod maintenance {\n    use super::*;\n' +
                src[start:end] + '}\nuse maintenance::maintain;\n' + src[end:])
PY
for out in first second; do
    cp "$tmp/$out/release/pending_prune" "$tmp/$out/original"
    cargo +1.95.0 rustc --bin pending_prune --locked --offline --release -j5 \
        --manifest-path "$tmp/slot/probe/Cargo.toml" --target-dir "$tmp/$out" \
        -- -Ccodegen-units=5 -Clink-arg=-Wl,--emit-relocs >"$tmp/$out.cursors.log" 2>&1 ||
        { tail -20 "$tmp/$out.cursors.log" >&2; exit 1; }
done
