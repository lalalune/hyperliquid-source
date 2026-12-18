"""MIT. Reuse the existing concise drop and abbreviation probes."""
from pathlib import Path
import sys

here = Path(__file__).resolve().parent
base = here.parent/"RE-008-node115-concise-cleanup"
s = (base/"model.rs").read_text().split("#[inline(never)]")[0]
for item in ("enum Map", "enum Incoming", "enum Received", "enum Outgoing", "struct Block", "struct Tc"):
    assert s.count(item) == 1
    s = s.replace(item, "#[derive(serde::Serialize)]\n"+item)
event = (here/"event.rs").read_text()
if sys.argv[1] == "fallback":
    event = event.replace("unwrap_or_else(|_| Json::Null)", "unwrap_or_default()")
if sys.argv[1] == "swapped":
    event = event.replace('"in"', '"tmp"').replace('"out"', '"in"').replace('"tmp"', '"out"')
b = (base/"summary.rs").read_text()
b = b[b.index("#[inline(never)]\npub fn abbreviate"):b.index("#[inline(never)]\nfn summary")]
b = b.replace("use serde_json::{to_value, Value};", "use serde_json::Value;")
Path("model.rs").write_text(s+event+b)
