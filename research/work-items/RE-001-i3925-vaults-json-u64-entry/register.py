#!/usr/bin/env python3
"""Register the two serde_json serialize_entry<str, u64> windows (idempotent).

The function is a serde_json generic shared by many components (24 rel32 call sites reach 0x2ebf720, two of them
from registered vaults serializers), so the windows are attributed to foundation / vendored-crates:serde_json,
like the u64 writer 0x2eac1f0 they call. Run from the repository root:
    python3 research/work-items/RE-001-i3925-vaults-json-u64-entry/register.py
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = "research/work-items/RE-001-i3925-vaults-json-u64-entry"
SHARD = "research/byte-windows/dep-vendored-crates-06.json"
sys.path.insert(0, str(ROOT / "tools"))
import vaults_registry_i3925 as vreg  # noqa: E402


def window(record, index):
    return {
        "id": record["id"],
        "label": "serde_json (1.0.154) SerializeMap::serialize_entry<str, u64> compact Vec<u8> " + record["start_va"],
        "component": "foundation", "target": "node115",
        "dependency": "vendored-crates", "dependency_identity": "vendored-crates:serde_json",
        "start": record["start"], "end": record["end"],
        "target_body_sha256": record["target_body_sha256"],
        "source": {"path": PACKET + "/bodies.bin", "encoding": "binary", "offset": record["body_offset"],
                   "length": record["size"], "body_sha256": record["body_sha256"]},
        "source_kind": "published-crate rebuild",
        "boundary_basis": ("Complete node #115 .text FDE matched by a rustc 1.95.0 ThinLTO serde_json 1.0.154 rebuild; "
                           "relocation-qualified, every call target masked-equal to the rebuilt callee (Refs #3925)"),
        "evidence": PACKET + "/records.json",
        "relocations": {"path": PACKET + "/records.json", "pointer": ["records", index, "relocations"]},
    }


def main():
    records = json.loads((ROOT / PACKET / "records.json").read_text(encoding="utf-8"))["records"]
    registered = vreg.load()["windows"]
    todo = [window(r, i) for i, r in enumerate(records)
            if not any(w["id"] != r["id"] and w["start"] < r["end"] and r["start"] < w["end"] for w in registered)]
    evidence = {PACKET + "/" + n: hashlib.sha256((ROOT / PACKET / n).read_bytes()).hexdigest()
                for n in ("records.json", "bodies.bin")}
    replaced, added = vreg.upsert_windows(todo, shard=SHARD, evidence=evidence)
    print(len(todo), "unclaimed of", len(records), "records:", added, "added,", replaced, "replaced")


if __name__ == "__main__":
    main()
