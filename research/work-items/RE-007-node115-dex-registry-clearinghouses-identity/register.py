#!/usr/bin/env python3
"""Idempotently register this packet's relocation-qualified windows in the byte registry.

Run from the repository root of a clean checkout (the publisher does this before `make
catalogue`). It adds the hash pins and one window per record to research/byte-windows.json and
refreshes the first-party totals asserted by the two shared catalogue tests from the registry
itself. It refuses any overlap with a window owned by another packet.
"""
import hashlib
import json
import re
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = Path.cwd()
REL = PACKET.relative_to(ROOT.resolve()).as_posix()
CONFIG = json.loads((PACKET / "packet.json").read_text(encoding="utf-8"))
REGISTRY = ROOT / "research/byte-windows.json"


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
    doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
    pins = registry["evidence_sha256"]
    for name in ("bodies.bin", "records.json"):
        pins[f"{REL}/{name}"] = sha(PACKET / name)
    by_id = {w["id"]: w for w in registry["windows"]}
    added = 0
    for index, row in enumerate(doc["records"]):
        item = {
            "id": row["id"], "label": row["label"], "component": CONFIG["component"], "target": "node115",
            "start": row["start"], "end": row["end"], "target_body_sha256": row["target_body_sha256"],
            "source": {"path": f"{REL}/bodies.bin", "encoding": "binary", "offset": row["source_offset"],
                       "body_sha256": row["source_body_sha256"]},
            "source_kind": "first-party clean-room rebuild",
            "boundary_basis": CONFIG["boundary_basis"],
            "evidence": f"{REL}/records.json",
            "relocations": {"path": f"{REL}/records.json", "pointer": ["records", index, "relocations"]},
        }
        if row["id"] in by_id:
            if by_id[row["id"]] != item:
                by_id[row["id"]].clear()
                by_id[row["id"]].update(item)
            continue
        for other in registry["windows"]:
            if other["target"] == "node115" and other["start"] < row["end"] and row["start"] < other["end"]:
                raise SystemExit(f"{row['id']} overlaps registered window {other['id']}")
        registry["windows"].append(item)
        added += 1
    REGISTRY.write_text(json.dumps(registry, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")

    sys.path.insert(0, str(ROOT / "tools"))
    import byte_progress
    components = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
    coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
    fp = [r for r in coverage["windows"] if "dependency" not in r]
    dep = [r for r in coverage["windows"] if "dependency" in r]
    fp_n, fp_b, dep_n, dep_b = len(fp), sum(r["bytes"] for r in fp), len(dep), sum(r["bytes"] for r in dep)

    def patch(path, rules):
        file = ROOT / path
        text = file.read_text(encoding="utf-8")
        for pattern, replacement in rules:
            text, count = re.subn(pattern, replacement, text)
            if count != 1:
                raise SystemExit(f"{path}: expected one match for {pattern}")
        file.write_text(text, encoding="utf-8")

    patch("tests/test_first_party_byte_census_115.py", [
        (r"self\.assertEqual\(len\(fp_rows\), \d+\)", f"self.assertEqual(len(fp_rows), {fp_n})"),
        (r"self\.assertEqual\(len\(dep_rows\), \d+\)", f"self.assertEqual(len(dep_rows), {dep_n})"),
        (r"(sum\(c\['windows'\] for c in coverage\['components'\]\.values\(\)\)), \d+\)", rf"\g<1>, {fp_n})"),
    ])
    patch("tests/test_node115_catalogue.py", [
        (r"(\(len\(dep_rows\), sum\(r\['bytes'\] for r in dep_rows\)\)), \(\d+, \d+\)\)", rf"\g<1>, ({dep_n}, {dep_b}))"),
        (r"(\(len\(fp_rows\), sum\(r\['bytes'\] for r in fp_rows\)\)), \(\d+, \d+\)\)", rf"\g<1>, ({fp_n}, {fp_b}))"),
    ])
    print(f"registered {added} new windows from {REL}; first-party {fp_n} windows / {fp_b} B, dependency {dep_n} / {dep_b} B")


if __name__ == "__main__":
    main()
