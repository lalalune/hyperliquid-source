"""Register only the two first-party readers. All callees are controls."""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, "tools")
import vaults_registry_i3925 as registry

p = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
records = json.loads((p/"records.json").read_text(encoding="utf-8"))["records"]
bodies = (p/"bodies.bin").read_bytes()
windows = []
for index, (r, va) in enumerate(zip(records, (0x18689f0, 0x2ff0360), strict=True)):
    off = r["source_offset"]
    if (va != r["start"] or not r["relocation_qualified"] or
            hashlib.sha256(bodies[off:off+r["bytes"]]).hexdigest() != r["source_body_sha256"]):
        raise ValueError("unexpected reader")
    count = len(r["relocations"])
    windows.append({
        "id": f"node115-risk-spot-clearinghouse-sequence-{va:x}",
        "component": "risk", "target": "node115",
        "start": va, "end": r["end"],
        "label": f"SpotClearinghouse bin sequence visitor ({va:#x})",
        "target_body_sha256": r["target_body_sha256"],
        "source_kind": "first-party clean-room rebuild",
        "boundary_basis": f"Complete .eh_frame FDE and whole rustc 1.95.0 visit_seq STT_FUNC, equal outside {count} RELA fields",
        "evidence": str(p/"records.json"),
        "relocations": {"path": str(p/"records.json"), "pointer": ["records", index, "relocations"]},
        "source": {"path": str(p/"bodies.bin"), "encoding": "binary", "offset": off,
                   "length": r["bytes"], "body_sha256": r["source_body_sha256"]},
    })
shard = Path("research/byte-windows/fp-risk.json")
idx = json.loads(Path("research/byte-windows.json").read_bytes())
pins = {str(p/n): hashlib.sha256((p/n).read_bytes()).hexdigest() for n in ("records.json", "bodies.bin")}
seen = set()
for path in ["research/byte-windows.json", *idx["shards"]]:
    for w in json.loads(Path(path).read_bytes())["windows"]:
        for window in windows:
            if w["id"] == window["id"]:
                if path != str(shard) or w != window or w["id"] in seen:
                    raise ValueError("reader registration changed")
                seen.add(w["id"])
            elif w["target"] == "node115" and w["start"] < window["end"] and w["end"] > window["start"]:
                raise ValueError("overlaps " + w["id"])
if seen:
    if len(seen) != len(windows) or not pins.items() <= idx["evidence_sha256"].items():
        raise ValueError("inconsistent reader registrations")
    sys.exit(0)
old = shard.read_text(encoding="utf-8")
pretty = old.startswith("{\n")
if pretty:
    assert old == json.dumps(json.loads(old), indent=2) + "\n"
print("replaced, added", registry.upsert_windows(windows, shard=str(shard), evidence=pins))
if pretty:
    shard.write_text(json.dumps(json.loads(shard.read_text(encoding="utf-8")), indent=2) + "\n", encoding="utf-8")
