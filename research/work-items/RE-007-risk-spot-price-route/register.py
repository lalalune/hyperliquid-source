"""Add just the spot route to the risk shard and pin its two evidence files."""
from pathlib import Path
import hashlib
import json
import sys

sys.path.insert(0, "tools")
from vaults_registry_i3925 import upsert_windows

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
shard = Path("research/byte-windows/fp-risk.json")
record = str(here / "records.json")
body = str(here / "route.bin")
r = json.loads(Path(record).read_bytes())
window = dict(id="node115-risk-spot-route-3bf61d0", component="risk", target="node115",
              label="Spot clearinghouse direct or two-leg price selection, unmatched same-extent candidate, 13 register differences (0x3bf61d0)",
              start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
              source_kind="first-party clean-room rebuild",
              boundary_basis="Complete node #115 .eh_frame FDE, 32 CFI rows equal to rustc 1.95.0 route",
              evidence=record, source=dict(path=body, encoding="binary", offset=0,
                                           length=r["end"]-r["start"],
                                           body_sha256=r["source_body_sha256"]),
              relocations=dict(path=record, pointer=["relocations"]))
idx = json.loads(Path("research/byte-windows.json").read_bytes())
pins = {p: hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in (record, body)}
assert pins[body] == r["source_body_sha256"]
for path in ["research/byte-windows.json", *idx["shards"]]:
    for w in json.loads(Path(path).read_bytes())["windows"]:
        if w["id"] == window["id"]:
            if path != str(shard) or w != window or not pins.items() <= idx["evidence_sha256"].items():
                raise ValueError("route registration changed")
            sys.exit(0)
        if w["target"] == "node115" and w["start"] < r["end"] and w["end"] > r["start"]:
            raise ValueError("overlaps " + w["id"])
old = shard.read_text(encoding="utf-8")
pretty = old.startswith("{\n")
if pretty:
    assert old == json.dumps(json.loads(old), indent=2) + "\n"
print("replaced, added", upsert_windows([window], shard=str(shard), evidence=pins))
if pretty:
    shard.write_text(json.dumps(json.loads(shard.read_text(encoding="utf-8")), indent=2) + "\n", encoding="utf-8")
