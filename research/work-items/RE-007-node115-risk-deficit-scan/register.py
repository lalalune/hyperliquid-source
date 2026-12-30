#!/usr/bin/env python3
"""Idempotently register this packet's compared windows in the sharded byte registry.

Run from the repository root. Appends the windows to research/byte-windows/fp-risk.json
(or replaces them if already present), pins the evidence digests in the
research/byte-windows.json index, refuses overlaps with any registered node #115 window,
and adds the crate to the risk implementation paths in research/components.json.
It never changes a gate. Generated catalogue files are refreshed by `make catalogue`.
"""
import hashlib
import json
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = Path.cwd()
REL = PACKET.relative_to(ROOT.resolve()).as_posix()
SHARD = "research/byte-windows/fp-risk.json"
sys.path.insert(0, str(ROOT / "tools"))
from vaults_registry_i3925 import load, upsert_windows  # noqa: E402


def main():
    doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
    pins = {f"{REL}/{name}": hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
            for name in ("records.json", "bodies.bin")}
    ours = {r["id"] for r in doc["records"]}
    others = [w for w in load()["windows"] if w["id"] not in ours and w.get("target") == "node115"]
    windows = []
    for index, record in enumerate(doc["records"]):
        if not record.get("relocation_qualified"):
            raise SystemExit(f"{record['id']} is not relocation-qualified")
        for other in others:
            if other["start"] < record["end"] and record["start"] < other["end"]:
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
            "relocations": {"path": f"{REL}/records.json", "pointer": ["records", index, "relocations"]},
        }
        if record.get("dependency"):
            window["dependency"] = record["dependency"]
        windows.append(window)
    print("replaced, added", upsert_windows(windows, shard=SHARD, evidence=pins))

    components_path = ROOT / "research" / "components.json"
    components = json.loads(components_path.read_text(encoding="utf-8"))
    rows = components["components"] if isinstance(components, dict) else components
    row = next(c for c in rows if c["id"] == doc["component"])
    if doc["crate"] not in row["implementation_paths"]:
        row["implementation_paths"].append(doc["crate"])
        components_path.write_text(json.dumps(components, indent=2) + "\n", encoding="utf-8")
    print(f"registered {len(windows)} windows from {REL}")


if __name__ == "__main__":
    main()
