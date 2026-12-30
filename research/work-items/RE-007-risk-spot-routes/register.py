"""One unmatched whole function per distinct #115 FDE, no masks."""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, "tools")
import vaults_registry_i3925 as registry

p = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
rows = json.loads((p/"records.json").read_text(encoding="utf-8"))["records"]
windows = []
for r in rows:
    va = r["start"]
    windows.append({
        "id": f"node115-risk-spot-routes-{va:x}",
        "component": "risk", "target": "node115", "comparison_mode": "extent-mismatch",
        "start": va, "end": r["end"],
        "label": f"Spot placement planning and adjusted reply reset, {r['symbol']} ({va:#x})",
        "target_body_sha256": r["target_body_sha256"],
        "source_kind": "first-party clean-room rebuild",
        "boundary_basis": "Complete .eh_frame FDE and whole rustc 1.95.0 routing STT_FUNC, unequal extents",
        "evidence": str(p/"records.json"),
        "source": {"path": str(p/"bodies.bin"), "encoding": "binary", "offset": r["source_offset"],
                   "length": r["source_length"], "body_sha256": r["source_body_sha256"]},
    })
for w in registry.load()["windows"]:
    for row in windows:
        if w["target"] == "node115" and w["start"] < row["end"] and row["start"] < w["end"] and w != row:
            raise ValueError(w["id"])
hashes = {str(p/n): hashlib.sha256((p/n).read_bytes()).hexdigest() for n in ("records.json", "bodies.bin")}
print(registry.upsert_windows(windows, shard="research/byte-windows/fp-risk.json", evidence=hashes))
