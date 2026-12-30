"""Register only the complete first-party visitor. All callees are controls."""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, "tools")
import vaults_registry_i3925 as registry

p = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
r = json.loads((p/"records.json").read_text(encoding="utf-8"))["records"][0]
window = {
    "id": "node115-risk-oracle-bin-483cdf0",
    "component": "risk", "target": "node115",
    "start": r["start"], "end": r["end"],
    "label": "ReferenceOracle bin sequence visitor (0x483cdf0)",
    "target_body_sha256": r["target_body_sha256"],
    "source_kind": "first-party clean-room rebuild",
    "boundary_basis": "Complete .eh_frame FDE and whole rustc 1.95.0 oracle STT_FUNC, stack and scheduling differences",
    "evidence": str(p/"records.json"),
    "source": {"path": str(p/"bodies.bin"), "encoding": "binary", "offset": 0,
               "length": r["bytes"], "body_sha256": r["source_body_sha256"]},
}
for w in registry.load()["windows"]:
    if w["target"] == "node115" and w["start"] < r["end"] and r["start"] < w["end"] and w != window:
        raise ValueError(w["id"])
hashes = {str(p/n): hashlib.sha256((p/n).read_bytes()).hexdigest() for n in ("records.json", "bodies.bin")}
print(registry.upsert_windows([window], shard="research/byte-windows/fp-risk.json", evidence=hashes))
