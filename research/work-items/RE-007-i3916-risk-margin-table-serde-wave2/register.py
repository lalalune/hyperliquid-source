#!/usr/bin/env python3
"""Register RE-007-i3916-risk-margin-table-serde-wave2 windows in research/byte-windows/fp-risk.json."""
from __future__ import annotations

import glob
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
SHARD = ROOT / "research/byte-windows/fp-risk.json"


def main() -> None:
    rec_doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    records = rec_doc["records"]

    # Check zero overlap against every registered window file
    existing: dict[int, str] = {}
    for p in [ROOT / "research/byte-windows.json"] + [
        Path(x) for x in sorted(glob.glob(str(ROOT / "research/byte-windows/*.json")))
    ]:
        d = json.loads(p.read_text(encoding="utf-8"))
        ws = d.get("windows", d) if isinstance(d, dict) else d
        for w in ws:
            s = w.get("start", 0)
            va = int(s, 16) if isinstance(s, str) else int(s)
            existing[va] = str(p.relative_to(ROOT))

    shard_data = json.loads(SHARD.read_text(encoding="utf-8"))
    windows = shard_data["windows"] if isinstance(shard_data, dict) else shard_data
    existing_ids = {w["id"] for w in windows}

    added = 0
    for idx, rec in enumerate(records):
        va = int(rec["start"]) if isinstance(rec["start"], int) else int(rec["start"], 16)
        end = int(rec["end"]) if isinstance(rec["end"], int) else int(rec["end"], 16)
        if rec["id"] in existing_ids:
            continue
        if va in existing:
            raise RuntimeError(f"overlap: 0x{va:x} already registered in {existing[va]}")
        windows.append(
            {
                "id": rec["id"],
                "target": "node115",
                "component": "risk",
                "label": rec["label"],
                "start": va,
                "end": end,
                "target_body_sha256": rec["target_body_sha256"],
                "source_kind": "rustc 1.95.0 post-ThinLTO object (zero-registry offline)",
                "evidence": "research/work-items/RE-007-i3916-risk-margin-table-serde-wave2/records.json",
                "source": {
                    "path": "research/work-items/RE-007-i3916-risk-margin-table-serde-wave2/bodies.bin",
                    "encoding": "binary",
                    "offset": rec["source_offset"],
                    "length": rec["body_length"],
                    "body_sha256": rec["source_body_sha256"],
                },
                "relocations": {
                    "path": "research/work-items/RE-007-i3916-risk-margin-table-serde-wave2/records.json",
                    "pointer": ["records", idx, "relocations"],
                },
                "boundary_basis": (
                    "Complete #115 .eh_frame FDE matched to rustc 1.95.0 post-ThinLTO object from "
                    "src/node115-risk-margin-table-serde (zero crates.io deps, 0 non-relocation byte diffs)."
                ),
            }
        )
        added += 1

    if isinstance(shard_data, dict):
        shard_data["windows"] = windows
        SHARD.write_text(json.dumps(shard_data, indent=2) + "\n", encoding="utf-8")
    else:
        SHARD.write_text(json.dumps(windows, indent=2) + "\n", encoding="utf-8")
    print(f"REGISTERED_OK: added {added} windows into {SHARD.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
