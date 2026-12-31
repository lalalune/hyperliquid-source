#!/usr/bin/env python3
"""Idempotently register this packet's windows in research/byte-windows.json.

Run from a repository root (the publisher runs it inside a clean checkout of main
and then regenerates the catalogue). Rewrites only this packet's own rows/pins.
"""
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PACKET_REL = HERE.relative_to(ROOT.resolve()).as_posix()
REG = ROOT / "research" / "byte-windows.json"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    spec = json.loads((HERE / "spec.json").read_text(encoding="utf-8"))
    reg = json.loads(REG.read_text(encoding="utf-8"))
    rec_rel, bod_rel = f"{PACKET_REL}/records.json", f"{PACKET_REL}/bodies.bin"
    reg["evidence_sha256"][rec_rel] = sha(HERE / "records.json")
    reg["evidence_sha256"][bod_rel] = sha(HERE / "bodies.bin")
    mine = {r["id"] for r in doc["records"]}
    kept = [w for w in reg["windows"] if w["id"] not in mine]
    for w in kept:
        for r in doc["records"]:
            if w["target"] == "node115" and w["start"] < r["end"] and r["start"] < w["end"]:
                raise SystemExit(f"{r['id']} overlaps registered window {w['id']}")
    basis = {w["id"]: w["boundary_basis"] for w in spec["windows"]}
    for i, r in enumerate(doc["records"]):
        row = {
            "id": r["id"], "label": r["label"], "component": r["component"], "target": "node115",
            "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
            "source": {"path": bod_rel, "encoding": "binary", "offset": r["source_offset"],
                       "length": r["source_length"], "body_sha256": r["source_body_sha256"]},
            "source_kind": "first-party clean-room rebuild",
            "boundary_basis": basis[r["id"]],
            "evidence": rec_rel,
        }
        if r["status"] == "unmatched-extent":
            row["comparison_mode"] = "extent-mismatch"
            row["relocations"] = None
        else:
            row["relocations"] = {"path": rec_rel, "pointer": ["records", i, "relocations"]}
        kept.append(row)
    reg["windows"] = kept
    REG.write_text(json.dumps(reg, separators=(",", ":"), ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    paths = spec.get("implementation_paths", [])
    if paths:
        comp_path = ROOT / "research" / "components.json"
        comps = json.loads(comp_path.read_text(encoding="utf-8"))
        row = next(c for c in comps["components"] if c["id"] == spec["component"])
        have = row.setdefault("implementation_paths", [])
        added = [p for p in paths if p not in have]
        if added:
            have.extend(added)
            comp_path.write_text(json.dumps(comps, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"registered {len(doc['records'])} windows from {PACKET_REL}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
