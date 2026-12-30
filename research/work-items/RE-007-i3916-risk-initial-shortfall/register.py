#!/usr/bin/env python3
"""Upgrade node115-risk-available-margin-shortfall-3bebd70 from extent-mismatch to relocation-qualified."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
BW = ROOT / "research/byte-windows.json"
COMP = ROOT / "research/components.json"


def main() -> None:
    rec = json.loads((HERE / "records.json").read_text(encoding="utf-8"))["records"][0]
    bw = json.loads(BW.read_text(encoding="utf-8"))

    # Pin evidence hashes
    for f in ("records.json", "bodies.bin"):
        rel = f"research/work-items/RE-007-i3916-risk-initial-shortfall/{f}"
        bw["evidence_sha256"][rel] = hashlib.sha256((HERE / f).read_bytes()).hexdigest()

    replaced = False
    for i, w in enumerate(bw["windows"]):
        if w.get("id") == "node115-risk-available-margin-shortfall-3bebd70":
            bw["windows"][i] = {
                "id": "node115-risk-available-margin-shortfall-3bebd70",
                "component": "risk",
                "target": "node115",
                "start": rec["start"],
                "end": rec["end"],
                "label": rec["label"],
                "source_kind": "rustc 1.95.0 post-ThinLTO object (zero-registry offline)",
                "target_body_sha256": rec["target_body_sha256"],
                "boundary_basis": (
                    "Complete #115 .eh_frame FDE (898 B) matched to rustc 1.95.0 post-ThinLTO object "
                    "from src/node115-risk-initial-shortfall (0 external deps, 0 non-relocation byte diffs)."
                ),
                "evidence": "research/work-items/RE-007-i3916-risk-initial-shortfall/records.json",
                "source": {
                    "path": "research/work-items/RE-007-i3916-risk-initial-shortfall/bodies.bin",
                    "encoding": "binary",
                    "offset": 0,
                    "length": rec["body_length"],
                    "body_sha256": rec["source_body_sha256"],
                },
                "relocations": {
                    "path": "research/work-items/RE-007-i3916-risk-initial-shortfall/records.json",
                    "pointer": ["records", 0, "relocations"],
                },
            }
            replaced = True
            break
    if not replaced:
        raise RuntimeError("existing window node115-risk-available-margin-shortfall-3bebd70 not found")
    BW.write_text(json.dumps(bw, separators=(",", ":")) + "\n", encoding="utf-8")

    comp = json.loads(COMP.read_text(encoding="utf-8"))
    for c in comp["components"]:
        if c["id"] == "risk":
            if "src/node115-risk-initial-shortfall" not in c["implementation_paths"]:
                c["implementation_paths"].append("src/node115-risk-initial-shortfall")
    COMP.write_text(json.dumps(comp, indent=2) + "\n", encoding="utf-8")
    print("UPGRADED_OK: node115-risk-available-margin-shortfall-3bebd70 -> 898/898 B relocation-qualified (0 diffs)")


if __name__ == "__main__":
    main()
