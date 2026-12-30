"""Add the two MarginTable writer copies to the risk shard and pin their evidence files."""
from pathlib import Path
import hashlib
import json
import sys

sys.path.insert(0, "tools")
from vaults_registry_i3925 import upsert_windows

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
shard = Path("research/byte-windows/fp-risk.json")
body = str(here / "writer.bin")
windows, pins = [], {}
for start in (0x274E900, 0x4D71B30):
    record = str(here / ("records-%x.json" % start))
    r = json.loads(Path(record).read_bytes())
    assert r["start"] == start
    windows.append(dict(
        id="node115-risk-margin-table-writer-%x" % start, component="risk", target="node115",
        label="unmatched same-extent candidate: MarginTable MessagePack writer, partial (0x%x)" % start,
        start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
        source_kind="first-party clean-room rebuild",
        boundary_basis="Complete node #115 .eh_frame FDE, compiled Rust 1.95.0 ThinLTO, two displaced calls excluded from mask",
        evidence=record, source=dict(path=body, encoding="binary", offset=0, length=r["end"] - r["start"],
                                     body_sha256=r["source_body_sha256"]),
        relocations=dict(path=record, pointer=["relocations"])))
    pins[record] = hashlib.sha256(Path(record).read_bytes()).hexdigest()
    assert hashlib.sha256(Path(body).read_bytes()).hexdigest() == r["source_body_sha256"]
pins[body] = hashlib.sha256(Path(body).read_bytes()).hexdigest()
idx = json.loads(Path("research/byte-windows.json").read_bytes())
ids = {w["id"] for w in windows}
for path in ["research/byte-windows.json", *idx["shards"]]:
    for w in json.loads(Path(path).read_bytes())["windows"]:
        if w["id"] in ids:
            continue
        for n in windows:
            if w["target"] == "node115" and w["start"] < n["end"] and w["end"] > n["start"]:
                raise ValueError("overlaps " + w["id"])
old = shard.read_text(encoding="utf-8")
pretty = old.startswith("{\n")
print("replaced, added", upsert_windows(windows, shard=str(shard), evidence=pins))
if pretty:
    shard.write_text(json.dumps(json.loads(shard.read_text(encoding="utf-8")), indent=2) + "\n", encoding="utf-8")
