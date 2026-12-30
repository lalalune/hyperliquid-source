"""Add just the built-in tier initializer to the risk shard and pin its two evidence files."""
from pathlib import Path
import hashlib
import json
import sys

sys.path.insert(0, "tools")
from vaults_registry_i3925 import upsert_windows

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
shard = Path("research/byte-windows/fp-risk.json")
record = str(here / "records.json")
body = str(here / "builtin.bin")
r = json.loads(Path(record).read_bytes())
window = dict(id="node115-risk-builtin-tier-init-38dfb50", component="risk", target="node115",
              label="Built-in margin tier array initializer (0x38dfb50)",
              start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
              source_kind="first-party clean-room rebuild",
              boundary_basis="Complete node #115 .eh_frame FDE, unmatched against whole rustc 1.95.0 LazyLock initializer symbol",
              evidence=record, source=dict(path=body, encoding="binary", offset=0,
                                           length=r["source_length"],
                                           body_sha256=r["source_body_sha256"]),
              comparison_mode="extent-mismatch")
idx = json.loads(Path("research/byte-windows.json").read_bytes())
pins = {p: hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in (record, body)}
assert pins[body] == r["source_body_sha256"]
for path in ["research/byte-windows.json", *idx["shards"]]:
    for w in json.loads(Path(path).read_bytes())["windows"]:
        if w["id"] == window["id"]:
            if path != str(shard) or w != window or not pins.items() <= idx["evidence_sha256"].items():
                raise ValueError("initializer registration changed")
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
