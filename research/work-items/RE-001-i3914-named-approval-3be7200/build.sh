#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../../.."
mkdir -p work
tmp=$(mktemp -d work/named.XXXXXXXX)
echo "$tmp"
mkdir "$tmp/slot"
cp -R research/work-items/RE-010-node115-agent-named-approve-partial/probe "$tmp/slot/"
python3 - "$tmp/slot/probe/src/main.rs" "$here/named.rs" <<'PY'
from pathlib import Path
import sys
main, replacement = map(Path, sys.argv[1:])
s = main.read_text()
main.write_text(s[:s.index("mod named {")] + replacement.read_text() + "\n" + s[s.index("mod ap {"):])
PY
for dir in first second; do
    cargo +1.95.0 rustc --locked --offline --release -j4 --manifest-path "$tmp/slot/probe/Cargo.toml" \
        --target-dir "$tmp/$dir" -- -Csave-temps -Cllvm-args=-stackcoloring-lifetime-start-on-first-use=false \
        >"$tmp/$dir.log" 2>&1 || { tail -20 "$tmp/$dir.log" >&2; exit 1; }
done
