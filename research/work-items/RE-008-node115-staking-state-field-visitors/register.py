#!/usr/bin/env python3
"""Register this packet's windows and crate in the shared registries (idempotent).

Run from the repository root of a checkout that already contains this packet:
    python3 research/work-items/RE-008-node115-staking-state-field-visitors/register.py
"""
import hashlib
import json
from pathlib import Path

PACKET = "research/work-items/RE-008-node115-staking-state-field-visitors"
CRATE = "src/node115-staking-field-visitors"
ROOT = Path.cwd()


def main():
    windows_path = f"{PACKET}/windows.json"
    bodies_path = f"{PACKET}/bodies.bin"
    document = json.loads((ROOT / windows_path).read_text(encoding="utf-8"))
    registry_file = ROOT / "research/byte-windows.json"
    registry = json.loads(registry_file.read_text(encoding="utf-8"))
    for path in (windows_path, bodies_path):
        registry["evidence_sha256"][path] = hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
    mine = {record["id"] for record in document["records"]}
    kept = [w for w in registry["windows"] if w["id"] not in mine]
    for index, record in enumerate(document["records"]):
        kept.append({
            "id": record["id"], "label": record["label"], "component": "staking", "target": "node115",
            "start": record["start"], "end": record["end"],
            "target_body_sha256": record["target_body_sha256"],
            "source": {"path": bodies_path, "encoding": "binary", "offset": record["source_offset"],
                       "body_sha256": record["source_body_sha256"]},
            "source_kind": "first-party clean-room rebuild",
            "boundary_basis": "Complete .eh_frame .text FDE matched by a rustc 1.95.0 rebuild of "
                              "src/node115-staking-field-visitors; every relocation field resolved and its "
                              "referenced constant, key string, jump table or GOT symbol compared",
            "evidence": windows_path,
            "relocations": {"path": windows_path, "pointer": ["records", index, "relocations"]},
        })
    registry["windows"] = kept
    registry_file.write_text(json.dumps(registry, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")

    components_file = ROOT / "research/components.json"
    text = components_file.read_text(encoding="utf-8")
    components = json.loads(text)
    rows = components["components"] if isinstance(components, dict) else components
    staking = next(row for row in rows if row["id"] == "staking")
    if CRATE not in staking["implementation_paths"]:
        staking["implementation_paths"].append(CRATE)
        components_file.write_text(json.dumps(components, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"registered {len(document['records'])} staking windows from {PACKET}")


if __name__ == "__main__":
    main()
