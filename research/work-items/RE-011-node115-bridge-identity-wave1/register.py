#!/usr/bin/env python3
"""Idempotently register this packet's relocation-qualified windows in the byte registry.

Run from the repository root of a clean checkout: python3 research/work-items/<packet>/register.py
Only relocation-qualified records are registered; the script refuses overlaps with other ids.
"""
import hashlib
import json
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = Path.cwd()
REL = PACKET.relative_to(ROOT.resolve()).as_posix()
REGISTRY = ROOT / "research" / "byte-windows.json"
PROGRESS = ROOT / "research" / "progress.json"


def main():
    document = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
    registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
    known = {item["id"] for item in registry["windows"]}
    added_raw = added_normalized = 0
    for index, record in enumerate(document["records"]):
        if not record["relocation_qualified"] or record["id"] in known:
            continue
        for item in registry["windows"]:
            if item.get("target") == "node115" and item["start"] < record["end"] and record["start"] < item["end"]:
                raise SystemExit(f"{record['id']} overlaps registered window {item['id']}")
        registry["windows"].append({
            "id": record["id"],
            "label": f"{record['component']} {record['role']} ({record['start_hex']})",
            "component": record["component"], "target": "node115",
            "start": record["start"], "end": record["end"],
            "target_body_sha256": record["target_body_sha256"],
            "source": {"path": f"{REL}/bodies.bin", "encoding": "binary",
                       "offset": record["source_offset"], "body_sha256": record["source_body_sha256"]},
            "source_kind": "first-party clean-room rebuild",
            "boundary_basis": "Complete node #115 .eh_frame .text FDE; independently authored Rust rebuilt with "
                              "rustc 1.95.0 (opt-level 3, overflow checks, thin LTO, PIC rlibs)",
            "evidence": f"{REL}/records.json",
            "relocations": {"path": f"{REL}/records.json", "pointer": ["records", index, "relocations"]},
        })
        added_raw += record["raw_equal"]
        added_normalized += not record["raw_equal"]
    for name in ("bodies.bin", "records.json"):
        registry["evidence_sha256"][f"{REL}/{name}"] = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
    REGISTRY.write_text(json.dumps(registry, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    if added_raw or added_normalized:
        progress_text = PROGRESS.read_text(encoding="utf-8")
        progress = json.loads(progress_text)
        row = progress["components"][document["component"]]
        row["raw_equal_bodies"] += added_raw
        row["normalized_only_bodies"] += added_normalized
        indent = 2 if progress_text.startswith('{\n  "') else (1 if progress_text.startswith('{\n "') else None)
        if indent is None:
            PROGRESS.write_text(json.dumps(progress, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
        else:
            PROGRESS.write_text(json.dumps(progress, indent=indent, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"registered {added_raw + added_normalized} new windows ({added_raw} raw-equal, {added_normalized} relocation-qualified)")


if __name__ == "__main__":
    main()
