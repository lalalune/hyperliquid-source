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
source.write_text(text[:text.index("pub fn run_all()")] + (packet / "roots.rs").read_text())
with (out / "Cargo.toml").open("a") as f:
    f.write("\n[profile.release.package.trading_state_encoders]\ncodegen-units = 8\n")
PY
RUSTFLAGS="-C save-temps" cargo +1.95.0 build -j2 --manifest-path "$out/Cargo.toml" \
    --offline --locked --release --target x86_64-unknown-linux-gnu
