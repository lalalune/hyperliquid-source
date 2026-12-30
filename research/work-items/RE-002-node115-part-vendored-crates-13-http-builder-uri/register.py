"""Write this packet's one window into research/byte-windows/dep-vendored-crates-p13.json and pin its evidence.

Run from the repository root: python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-http-builder-uri/register.py
"""
import hashlib, json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SHARD = "research/byte-windows/dep-vendored-crates-p13.json"
WID = "node115-vc13-httpuri-2acbe70"


def sha(b):
    return hashlib.sha256(b).hexdigest()


rec, = json.loads((HERE / "records.json").read_text(encoding="utf-8"))["records"]
blob = (HERE / "objects.bin").read_bytes()
body = blob[rec["source_offset"]:rec["source_offset"] + rec["end"] - rec["start"]]
assert sha(body) == rec["source_body_sha256"]
window = {
    "id": WID,
    "label": "http 0.2.12 request::Builder::uri::<String> (0x2acbe70)",
    "component": "foundation",
    "target": "node115",
    "start": rec["start"],
    "end": rec["end"],
    "target_body_sha256": rec["target_body_sha256"],
    "source": {"path": REL + "/objects.bin", "encoding": "binary", "offset": rec["source_offset"],
               "length": len(body), "body_sha256": rec["source_body_sha256"]},
    "source_kind": "published-crate rebuild",
    "boundary_basis": "Complete node #115 .text FDE and compiled function of equal size. Relocation fields are excluded; verify.py resolves each one against the target.",
    "evidence": REL + "/records.json",
    "relocations": {"path": REL + "/records.json", "pointer": ["records", 0, "relocations"]},
    "dependency": "vendored-crates",
    "dependency_identity": "vendored-crates:http",
}
shard = ROOT / SHARD
rows = [w for w in json.loads(shard.read_text(encoding="utf-8"))["windows"] if w["id"] != WID] + [window]
rows.sort(key=lambda w: w["start"])
shard.write_text(json.dumps(dict(schema_version=1, windows=rows), separators=(",", ":")) + "\n", encoding="utf-8")
path = ROOT / "research/byte-windows.json"
registry = json.loads(path.read_text(encoding="utf-8"))
assert SHARD in registry["shards"]
for name in ("objects.bin", "records.json"):
    registry["evidence_sha256"][REL + "/" + name] = sha((HERE / name).read_bytes())
path.write_text(json.dumps(registry, separators=(",", ":")) + "\n", encoding="utf-8")
print("registered", WID, rec["end"] - rec["start"], "bytes in", SHARD)
