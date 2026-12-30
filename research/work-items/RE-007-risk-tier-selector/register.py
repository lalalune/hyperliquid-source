"""Replace just the earlier mismatch in its own risk shard."""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, "tools")
import vaults_registry_i3925 as registry

p = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
r = json.loads((p/"records.json").read_text(encoding="utf-8"))["records"][0]
shard = Path("research/byte-windows/fp-risk.json")
ident = "node115-risk-tier-bounds-3cd80d0"
old, = [w for w in json.loads(shard.read_text(encoding="utf-8"))["windows"] if w["id"] == ident]
control = old.get("prior_candidate", old)
if (control["evidence"] != "research/work-items/RE-007-risk-tier-bounds/records.json"
        or control["comparison_mode"] != "extent-mismatch" or control["source"]["length"] != 448
        or control["target_body_sha256"] != r["target_body_sha256"]
        or (control["start"],control["end"]) != (r["start"],r["end"])
        or not r["relocation_qualified"] or r["bytes"] != 450):
    raise ValueError("unexpected window or build")
window = dict(control)
del window["comparison_mode"]
window.update(
    prior_candidate=control,
    boundary_basis="Complete .eh_frame FDE and rustc 1.95.0 recovered_range STT_FUNC, equal outside seven RELA fields",
    evidence=str(p/"records.json"),
    relocations={"path": str(p/"records.json"), "pointer": ["records", 0, "relocations"]},
    source={"path": str(p/"bodies.bin"), "encoding": "binary", "offset": 0,
            "length": 450, "body_sha256": r["source_body_sha256"]})
if old not in (control, window):
    raise ValueError("another comparison landed")
hashes = {str(p/n): hashlib.sha256((p/n).read_bytes()).hexdigest() for n in ("records.json","bodies.bin")}
registry.replace_windows([window], evidence=hashes)
