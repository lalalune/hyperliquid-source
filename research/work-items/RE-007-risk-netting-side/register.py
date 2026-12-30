"""Register only the complete first-party netting side. All callees are controls."""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, "tools")
import vaults_registry_i3925 as registry

p = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
r = json.loads((p/"qualified.json").read_text(encoding="utf-8"))
body = (p/"qualified.bin").read_bytes()
if (r["start"] != 0x469b990 or r["end"] != 0x469bc9f or len(body) != 783
        or hashlib.sha256(body).hexdigest() != r["source_body_sha256"]
        or not r["comparison"]["relocation_qualified"] or len(r["relocations"]) != 26):
    raise ValueError("rebuild with placed.py")
window = {
    "id": "node115-risk-netting-side-469b990",
    "component": "risk", "target": "node115",
    "start": r["start"], "end": r["end"],
    "label": "Child netting single-side margin test (0x469b990)",
    "target_body_sha256": r["target_body_sha256"],
    "source_kind": "first-party clean-room rebuild",
    "boundary_basis": "Complete .eh_frame FDE and whole rustc 1.95.0 side STT_FUNC with identical CIE and CFA",
    "evidence": str(p/"qualified.json"),
    "relocations": {"path": str(p/"qualified.json"), "pointer": ["relocations"]},
    "source": {"path": str(p/"qualified.bin"), "encoding": "binary", "offset": 0,
               "body_sha256": r["source_body_sha256"]},
}
for w in registry.load()["windows"]:
    if w["target"] == "node115" and w["start"] < r["end"] and r["start"] < w["end"] and w["id"] != window["id"]:
        raise ValueError(w["id"])
hashes = {str(p/n): hashlib.sha256((p/n).read_bytes()).hexdigest() for n in ("qualified.json", "qualified.bin")}
registry.replace_windows([window], evidence=hashes)
print(window["id"], hashes)
