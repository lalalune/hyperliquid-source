#!/usr/bin/env python3
"""Register this packet's windows whose extent no other registered window holds (idempotent).

18 of the 22 extents were registered later by the action-wire packet as
node115-alt-action-serialize-*; only the 4 SubAccount MessagePack serializers remain.
Run from the repository root:
    python3 research/work-items/RE-001-i3925-vaults-action-and-subaccount-serialize/register.py
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path.cwd()
PACKET = "research/work-items/RE-001-i3925-vaults-action-and-subaccount-serialize"
sys.path.insert(0, str(ROOT / "tools"))
import vaults_registry_i3925 as vreg  # noqa: E402


def window(record, index):
    return {
        "id": record["id"], "label": record["label"], "component": "vaults", "target": "node115",
        "start": record["start"], "end": record["end"],
        "target_body_sha256": record["target_body_sha256"],
        "source": {"path": f"{PACKET}/bodies.bin", "encoding": "binary", "offset": record["body_offset"],
                   "body_sha256": record["body_sha256"]},
        "source_kind": "first-party clean-room rebuild",
        "boundary_basis": ("Exact node #115 .text FDE matched by rustc 1.95.0 ThinLTO + tikv-jemallocator "
                           "serde::Serialize clean-room rebuild (rodata/CGU anchored, Refs #3925)"),
        "evidence": f"{PACKET}/records.json",
        "relocations": {"path": f"{PACKET}/records.json", "pointer": ["records", index, "relocations"]},
    }


def unclaimed(records, registered):
    """Records whose extent overlaps no registered window with a different id."""
    out = []
    for index, record in enumerate(records):
        if not any(w["id"] != record["id"] and w["start"] < record["end"] and record["start"] < w["end"]
                   for w in registered):
            out.append(window(record, index))
    return out


def main():
    records = json.loads((ROOT / PACKET / "records.json").read_text())["records"]
    todo = unclaimed(records, vreg.load()["windows"])
    evidence = {f"{PACKET}/{n}": hashlib.sha256((ROOT / PACKET / n).read_bytes()).hexdigest()
                for n in ("records.json", "bodies.bin")}
    replaced, added = vreg.upsert_windows(todo, evidence=evidence)
    print(f"{len(todo)} unclaimed of {len(records)} records: {added} added, {replaced} replaced", flush=True)


if __name__ == "__main__":
    main()
