"""RE-007. Register the two distinct full extents once. No helper credit."""
# SPDX-License-Identifier: MIT
from pathlib import Path
import hashlib
import json
import sys

sys.path.insert(0, "tools")
from vaults_registry_i3925 import upsert_windows

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
shard = "research/byte-windows/fp-risk.json"
index = "research/byte-windows.json"
record = str(here/"records.json")
data = json.loads(Path(record).read_bytes())
pins = {record: hashlib.sha256(Path(record).read_bytes()).hexdigest()}
windows = {}
for row in data["windows"]:
    va = row["start"]
    path = str(here/row["path"])
    code = Path(path).read_bytes()
    pins[path] = hashlib.sha256(code).hexdigest()
    if pins[path] != row["source_body_sha256"] or len(code) != row["source_length"]:
        raise ValueError(path)
    key = f"node115-risk-spot-route-{va:x}"
    windows[key] = dict(id=key, component="risk", target="node115",
                        label=f"Spot order routing, reply at +{row['projections'][0]['destination_source'][0][1]} ({va:#x})",
                        start=va, end=row["end"], target_body_sha256=row["target_body_sha256"],
                        source_kind="first-party clean-room rebuild",
                        boundary_basis="Complete node #115 .eh_frame FDE vs whole rustc 1.95.0 route symbol",
                        evidence=record, source=dict(path=path, encoding="binary", offset=0,
                                                      length=len(code), body_sha256=pins[path]),
                        comparison_mode="extent-mismatch")
idx = json.loads(Path(index).read_bytes())
seen = set()
for path in [index, *idx["shards"]]:
    for w in json.loads(Path(path).read_bytes())["windows"]:
        if w["id"] in windows:
            if path != shard or w != windows[w["id"]] or w["id"] in seen:
                raise ValueError("changed or duplicated " + w["id"])
            seen.add(w["id"])
        elif w["target"] == "node115" and any(w["start"] < r["end"] and w["end"] > r["start"]
                                              for r in windows.values()):
            raise ValueError("overlap " + w["id"])
if seen:
    if seen != windows.keys() or not pins.items() <= idx["evidence_sha256"].items():
        raise ValueError("partial or unpinned registration")
else:
    print("replaced, added", upsert_windows(list(windows.values()), shard=shard, evidence=pins))
