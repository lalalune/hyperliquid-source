"""Register only the unequal extents, with no aligned comparison or masks."""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, "tools")
import vaults_registry_i3925 as registry

p = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
r = json.loads((p/"records.json").read_text())
window = {
    "id": "node115-risk-spot-pools-3d4e560",
    "component": "risk", "target": "node115", "comparison_mode": "extent-mismatch",
    "start": r["start"], "end": r["end"],
    "label": "Spot fee and rebate pools with checked conversion and additions (0x3d4e560)",
    "target_body_sha256": r["target_body_sha256"],
    "source_kind": "first-party clean-room rebuild",
    "boundary_basis": "Complete .eh_frame FDE and whole rustc 1.95.0 accumulate STT_FUNC, unequal extents",
    "evidence": str(p/"records.json"),
    "source": {"path": str(p/"bodies.bin"), "encoding": "binary", "offset": 0,
               "length": r["source_length"], "body_sha256": r["source_body_sha256"]},
}
for w in registry.load()["windows"]:
    if w["target"] == "node115" and w["start"] < r["end"] and r["start"] < w["end"] and w != window:
        raise ValueError(w["id"])
hashes = {str(p/n): hashlib.sha256((p/n).read_bytes()).hexdigest() for n in ("records.json", "bodies.bin")}
print(registry.upsert_windows([window], shard="research/byte-windows/fp-risk.json", evidence=hashes))
