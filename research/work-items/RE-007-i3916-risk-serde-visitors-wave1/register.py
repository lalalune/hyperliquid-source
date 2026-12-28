#!/usr/bin/env python3
"""Idempotently register Wave 1 risk windows into research/byte-windows/fp-risk.json."""
import hashlib
import json
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = Path.cwd()
REL = PACKET.relative_to(ROOT.resolve()).as_posix()


def main():
    doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
    reg_path = ROOT / "research" / "byte-windows.json"
    shard_path = ROOT / "research" / "byte-windows" / "fp-risk.json"
    reg = json.loads(reg_path.read_text(encoding="utf-8"))
    shard = json.loads(shard_path.read_text(encoding="utf-8"))

    for name in ("records.json", "bodies.bin"):
        reg["evidence_sha256"][f"{REL}/{name}"] = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()

    ours = {r["id"] for r in doc["records"]}
    existing_all = [w for w in reg["windows"] if w["id"] not in ours]
    shard_windows = [w for w in shard["windows"] if w["id"] not in ours]

    for index, record in enumerate(doc["records"]):
        for other in existing_all + shard_windows:
            if other["target"] == "node115" and other["start"] < record["end"] and record["start"] < other["end"]:
                raise SystemExit(f"{record['id']} overlaps registered window {other['id']}")
        shard_windows.append({
            "id": record["id"],
            "component": "risk",
            "target": "node115",
            "start": record["start"],
            "end": record["end"],
            "label": f"{record['role']} ({record['start']:#x})",
            "source_kind": "first-party clean-room rebuild",
            "target_body_sha256": record["target_body_sha256"],
            "boundary_basis": "Complete node #115 .eh_frame FDE extent; whole rustc 1.95.0 STT_FUNC body of " + record["function"],
            "evidence": f"{REL}/records.json",
            "source": {
                "path": f"{REL}/bodies.bin",
                "encoding": "binary",
                "offset": record["source_offset"],
                "length": record["built_bytes"],
                "body_sha256": record["source_body_sha256"],
            },
            "relocations": {"path": f"{REL}/records.json", "pointer": ["records", index, "relocations"]},
        })

    shard["windows"] = shard_windows
    shard_path.write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")
    reg_path.write_text(json.dumps(reg, separators=(",", ":")) + "\n", encoding="utf-8")

    comp_path = ROOT / "research" / "components.json"
    comps = json.loads(comp_path.read_text(encoding="utf-8"))
    rows = comps["components"] if isinstance(comps, dict) else comps
    row = next(c for c in rows if c["id"] == "risk")
    if doc["crate"] not in row["implementation_paths"]:
        row["implementation_paths"].append(doc["crate"])
        comp_path.write_text(json.dumps(comps, indent=2) + "\n", encoding="utf-8")
    print(f"registered {len(doc['records'])} windows into {shard_path.relative_to(ROOT)} from {REL}")


if __name__ == "__main__":
    main()
