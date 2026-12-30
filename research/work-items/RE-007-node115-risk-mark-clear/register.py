#!/usr/bin/env python3
"""Idempotently register this packet's unequal-extent candidate; never changes a gate."""
import hashlib
import json
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = Path.cwd()
REL = PACKET.relative_to(ROOT.resolve()).as_posix()


def main():
    doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
    registry_path = ROOT / "research" / "byte-windows.json"
    registry_text = registry_path.read_text(encoding="utf-8")
    registry = json.loads(registry_text)
    indent = 2 if "\n  \"" in registry_text else None
    for name in ("records.json", "bodies.bin"):
        registry["evidence_sha256"][f"{REL}/{name}"] = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
    ours = {r["id"] for r in doc["records"]}
    windows = [w for w in registry["windows"] if w["id"] not in ours]
    for index, record in enumerate(doc["records"]):
        for other in windows:
            if other["target"] == "node115" and other["start"] < record["end"] and record["start"] < other["end"]:
                raise SystemExit(f"{record['id']} overlaps registered window {other['id']}")
        window = {
            "id": record["id"], "component": record["component"], "target": "node115",
            "start": record["start"], "end": record["end"],
            "label": f"{record['role']} ({record['start']:#x})",
            "source_kind": "first-party clean-room rebuild",
            "target_body_sha256": record["target_body_sha256"],
            "boundary_basis": "Complete node #115 .eh_frame FDE extent; whole rustc 1.95.0 STT_FUNC body of "
                              + record["function"],
            "evidence": f"{REL}/records.json",
            "source": {"path": f"{REL}/bodies.bin", "encoding": "binary",
                       "offset": record["source_offset"], "length": record["built_bytes"],
                       "body_sha256": record["source_body_sha256"]},
        }
        if record["relocations"] is not None:
            window["relocations"] = {"path": f"{REL}/records.json", "pointer": ["records", index, "relocations"]}
        else:
            window["comparison_mode"] = "extent-mismatch"
        windows.append(window)
    registry["windows"] = windows
    encoded = (json.dumps(registry, indent=2) if indent is not None
               else json.dumps(registry, separators=(",", ":")))
    registry_path.write_text(encoded + "\n", encoding="utf-8")

    components_path = ROOT / "research" / "components.json"
    components = json.loads(components_path.read_text(encoding="utf-8"))
    rows = components["components"] if isinstance(components, dict) else components
    row = next(c for c in rows if c["id"] == doc["component"])
    if doc["crate"] not in row["implementation_paths"]:
        row["implementation_paths"].append(doc["crate"])
        components_path.write_text(json.dumps(components, indent=2) + "\n", encoding="utf-8")
    print(f"registered {len(ours)} unequal-extent window from {REL}; no identity credit or gate change")


if __name__ == "__main__":
    main()
