"""Supersede this lane's original extent mismatch in place. Keep its evidence pins."""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, "tools")
from vaults_registry_i3925 import replace_windows

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
index = Path("research/byte-windows.json")
shard = Path("research/byte-windows/fp-risk.json")
old = "research/work-items/RE-007-risk-builtin-tier-init"
key = "node115-risk-builtin-tier-init-38dfb50"
record = str(here/"records.json")
body = str(here/"initializer.bin")
r = json.loads(Path(record).read_bytes())
pins = {p: hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in (body, record)}
if pins[body] != r["source_body_sha256"] or r["end"] - r["start"] != Path(body).stat().st_size:
    raise ValueError("wrong source extent")
idx = json.loads(index.read_bytes())
hits = [(path, w) for path in [str(index), *idx["shards"]]
        for w in json.loads(Path(path).read_bytes())["windows"]
        if w["id"] == key or (w["target"] == "node115" and w["start"] < r["end"]
                              and r["start"] < w["end"])]
(path, current), = hits
if path != str(shard) or current["id"] != key or current["component"] != "risk":
    raise ValueError("unexpected overlap or owner")
if any(current[k] != r[k] for k in ("start", "end", "target_body_sha256")):
    raise ValueError("target changed")
updated = dict(current, evidence=record, comparison_mode="offset-aligned",
               boundary_basis="Complete node #115 .eh_frame FDE versus whole rustc 1.95.0 initializer, three instruction pairs differ",
               source=dict(path=body, encoding="binary", offset=0, length=r["end"]-r["start"],
                           body_sha256=pins[body]),
               relocations=dict(path=record, pointer=["relocations"]))
if current == updated and pins.items() <= idx["evidence_sha256"].items():
    sys.exit(0)
if (current["comparison_mode"] != "extent-mismatch" or current["evidence"] != old+"/records.json"
        or current["source"]["path"] != old+"/builtin.bin"
        or current["source"]["body_sha256"] != hashlib.sha256(Path(old+"/builtin.bin").read_bytes()).hexdigest()):
    raise ValueError("another result superseded the initial comparison")
replace_windows([updated], pins)
