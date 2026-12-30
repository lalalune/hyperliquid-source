"""Register the complete debit and the complete tracker."""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, "tools")
import vaults_registry_i3925 as registry

p = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
doc = json.loads((p/"records.json").read_text(encoding="utf-8"))
r = doc["records"][0]
window = {
    "id": "node115-risk-spot-debit-5aefb10",
    "component": "risk", "target": "node115",
    "start": r["start"], "end": r["end"],
    "label": "Spot debit, two recipient credits and residual pool (0x5aefb10)",
    "target_body_sha256": r["target_body_sha256"],
    "source_kind": "first-party clean-room rebuild",
    "boundary_basis": "Complete .eh_frame FDE and whole rustc 1.95.0 split STT_FUNC, equal outside 35 RELA fields",
    "evidence": str(p/"records.json"),
    "source": {"path": str(p/"bodies.bin"), "encoding": "binary", "offset": 0,
               "length": r["size"], "body_sha256": r["source_body_sha256"]},
    "relocations": {"path": str(p/"records.json"), "pointer": ["records", 0, "relocations"]},
}
tr = doc["tracker"]
windows = [window, {
    "id": "node115-risk-spot-tracker-3c003c0",
    "component": "risk", "target": "node115",
    "start": tr["start"], "end": tr["end"],
    "label": "Spot per-user token set insertion (0x3c003c0)",
    "target_body_sha256": tr["target_body_sha256"],
    "source_kind": "first-party clean-room rebuild",
    "boundary_basis": "Complete .eh_frame FDE and whole rustc 1.95.0 track STT_FUNC, equal outside 13 RELA fields",
    "evidence": str(p/"records.json"),
    "relocations": {"path": str(p/"records.json"), "pointer": ["tracker", "relocations"]},
    "source": {"path": str(p/"tracker.bin"), "encoding": "binary", "offset": 0,
               "length": tr["bytes"], "body_sha256": tr["source_body_sha256"]},
}]
for w in registry.load()["windows"]:
    for candidate in windows:
        if (w["target"] == "node115" and w["start"] < candidate["end"]
                and candidate["start"] < w["end"] and w["id"] != candidate["id"]):
            raise ValueError(w["id"])
hashes = {str(p/n): hashlib.sha256((p/n).read_bytes()).hexdigest()
          for n in ("records.json", "bodies.bin", "tracker.bin")}
print(registry.upsert_windows(windows, shard="research/byte-windows/fp-risk.json", evidence=hashes))
