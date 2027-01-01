#!/bin/bash
set -euo pipefail
if [ "$#" -ne 0 ]; then
    echo "usage: $0" >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../../.."
mkdir -p work
tmp=$(mktemp -d work/approve.XXXXXXXX)
echo "$tmp"
mkdir "$tmp/slot"
cp -R research/work-items/RE-010-node115-agent-approve-partial/probe "$tmp/slot/"
src="$tmp/slot/probe/src/main.rs"
python3 - "$src" "$here/approval.rs" <<'PY'
from pathlib import Path
import sys
path, module = map(Path, sys.argv[1:])
s = path.read_text().replace("Eq, Hash, PartialOrd", "Eq, PartialOrd")
path.write_text(s[:s.index("mod ap {")] + module.read_text() + "\n" + s[s.index("/// Shape"):])
PY
for dir in first second; do
    cargo +1.95.0 rustc --locked --offline --release -j5 --manifest-path "$tmp/slot/probe/Cargo.toml" \
        --target-dir "$tmp/$dir" -- -Clink-arg=-Wl,--emit-relocs >"$tmp/$dir.log" 2>&1 ||
        { tail -20 "$tmp/$dir.log" >&2; exit 1; }
done
