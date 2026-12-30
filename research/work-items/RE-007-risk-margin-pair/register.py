"""Add just the margin pair writer to the risk shard and pin its two evidence files."""
from pathlib import Path
import hashlib
import json
import sys

sys.path.insert(0, "tools")
from vaults_registry_i3925 import upsert_windows

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
shard = Path("research/byte-windows/fp-risk.json")
record = str(here / "records.json")
body = str(here / "pair.bin")
r = json.loads(Path(record).read_bytes())
window = dict(id="node115-risk-margin-pair-2290d80", component="risk", dependency="vendored-crates", target="node115",
              label="serde_core (&u32, &MarginTable) MessagePack tuple writer (0x2290d80)",
              start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
              source_kind="serde_core tuple specialization with risk MarginTable",
              boundary_basis="Complete node #115 .eh_frame FDE, compiled Rust 1.95.0 ThinLTO, 5 PLT32 calls",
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
                raise ValueError("writer registration changed")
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
