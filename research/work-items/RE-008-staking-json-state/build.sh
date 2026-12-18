#!/usr/bin/env bash
set -euo pipefail
out=$1
here=$(dirname "$0")
base=research/work-items/RE-002-node115-trading-state-encoders/harness
mkdir -p "$out"
git archive 1a3e8927f730fedbf665a865d68d041d5cdce9a8:"$base" | tar -x -C "$out"
python3 - "$out" "$here" "$base" "${2-}" <<'PY'
from pathlib import Path
import re
import sys

out, packet, base = map(Path, sys.argv[1:4])
# Preserve the harness's vendored paths when copying it into work/.
for manifest in out.rglob("Cargo.toml"):
    origin = base / manifest.relative_to(out).parent
    manifest.write_text(re.sub(
        r'path = "(\.\./\.\./[^"]+)"',
        lambda m: f'path = "{(origin / m[1]).resolve()}"', manifest.read_text()))

source = out / "l/src/lib.rs"
text = source.read_text()
start = text.index("pub struct CStaking {")
end = text.index("\n}", start)
skip = '#[serde(skip_serializing_if = "is_default")] '
assert text[start:end].count(skip) == 5
if sys.argv[4] != "skip":
    text = text[:start] + text[start:end].replace(skip, "") + text[end:]
source.write_text(text[:text.index("pub fn run_all()")] + (packet / "roots.rs").read_text())
PY
RUSTFLAGS="-C save-temps" cargo +1.95.0 build -j4 --manifest-path "$out/Cargo.toml" \
    --offline --locked --release --target x86_64-unknown-linux-gnu
