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
text = text[:start] + text[start:end].replace(skip, "") + text[end:]
roots = (packet.parent / "RE-008-staking-json-state/roots.rs").read_text()
text = text[:text.index("pub fn run_all()")] + roots
before = """#[derive(Ser, PartialEq)]
pub struct UserDelegation { pub a: u64, pub b: u64, pub c: u64 }"""
assert text.count(before) == 1
if sys.argv[4] != "control":
    text = text.replace(before, (packet / "delegation.rs").read_text())
    text = text.replace("pub fn run_all() {", "pub fn run_all() {\n    number_writers();")
    it = out / "l/src/l1_map.rs"
    arm = "Entries::Large(e) => e.next()"
    assert it.read_text().count(arm) == 1
    it.write_text(it.read_text().replace(arm, "Entries::Large(e) => tree_next(e)") +
                  (packet / "tree.rs").read_text())
source.write_text(text)
PY
RUSTFLAGS="-C save-temps" cargo +1.95.0 build -j4 --manifest-path "$out/Cargo.toml" \
    --offline --locked --release --target x86_64-unknown-linux-gnu
