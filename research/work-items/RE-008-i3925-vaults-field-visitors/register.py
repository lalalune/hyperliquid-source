#!/usr/bin/env python3
"""Register this packet's windows (vaults shard) and crate path (idempotent).

Run from the repository root:
    python3 research/work-items/RE-008-i3925-vaults-field-visitors/register.py
"""
import hashlib
import json
import sys
from pathlib import Path

PACKET = "research/work-items/RE-008-i3925-vaults-field-visitors"
CRATE = "src/node115-vaults-field-visitors"
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
import vaults_registry_i3925 as vreg  # noqa: E402


def windows(document, windows_path, bodies_path):
    for index, record in enumerate(document["records"]):
        yield {
            "id": record["id"], "label": record["label"], "component": "vaults", "target": "node115",
            "start": record["start"], "end": record["end"],
            "target_body_sha256": record["target_body_sha256"],
            "source": {"path": bodies_path, "encoding": "binary", "offset": record["source_offset"],
                       "body_sha256": record["source_body_sha256"]},
            "source_kind": "first-party clean-room rebuild",
            "boundary_basis": "Complete .eh_frame .text FDE matched by a rustc 1.95.0 rebuild of "
                              "src/node115-vaults-field-visitors; every relocation field resolved and its "
                              "referenced constant or jump table compared",
            "evidence": windows_path,
            "relocations": ({"path": windows_path, "pointer": ["records", index, "relocations"]}
                            if record["relocations"] else None),
        }


def main():
    windows_path = f"{PACKET}/windows.json"
    bodies_path = f"{PACKET}/bodies.bin"
    document = json.loads((ROOT / windows_path).read_text(encoding="utf-8"))
    evidence = {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in (windows_path, bodies_path)}
    current = {w["id"]: w for w in vreg.load()["windows"]}
    # Keep windows a later packet already upgraded (they hold this packet's window as prior_candidate).
    mine = [w for w in windows(document, windows_path, bodies_path)
            if current.get(w["id"], w)["evidence"] == windows_path]
    replaced, added = vreg.upsert_windows(mine, evidence=evidence)

    components_file = ROOT / "research/components.json"
    components = json.loads(components_file.read_text(encoding="utf-8"))
    rows = components["components"] if isinstance(components, dict) else components
    vaults = next(row for row in rows if row["id"] == "vaults")
    if CRATE not in vaults["implementation_paths"]:
        vaults["implementation_paths"].append(CRATE)
        components_file.write_text(json.dumps(components, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"vaults field visitors: {added} windows added, {replaced} replaced from {PACKET}")


if __name__ == "__main__":
    main()
