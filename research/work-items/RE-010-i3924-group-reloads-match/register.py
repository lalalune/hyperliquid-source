#!/usr/bin/env python3
"""Supersede 0x523f7f0 and 0x523ff20 in ported-codex-branches-115.json preserving prior_candidate verbatim."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402

PACKET_REL = "research/work-items/RE-010-i3924-group-reloads-match"
SHARD_REL = "research/byte-windows/ported-codex-branches-115.json"
INDEX_REL = "research/byte-windows.json"


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def check_zero_overlaps(shard_windows, updated_vas):
    """Confirm updated intervals do not overlap any window across research/byte-windows/*.json."""
    intervals = []
    for p in sorted((ROOT / "research/byte-windows").glob("*.json")):
        if p.name == "ported-codex-branches-115.json":
            wins = shard_windows
        else:
            wins = json.loads(p.read_bytes()).get("windows", [])
        for w in wins:
            if w.get("target", "node115") != "node115":
                continue
            intervals.append((w["start"], w["end"], p.name, w["id"]))
    intervals.sort()
    for i in range(len(intervals) - 1):
        s1, e1, f1, id1 = intervals[i]
        s2, e2, f2, id2 = intervals[i + 1]
        if s2 < e1:
            if s1 in updated_vas or s2 in updated_vas:
                raise ValueError(f"overlap involving updated window: {id1} ({f1}) vs {id2} ({f2})")


def main():
    image = uc.load_target()
    doc = bp.loads_evidence((HERE / "records.json").read_text())
    shard_path = ROOT / SHARD_REL
    index_path = ROOT / INDEX_REL

    shard = bp.loads_evidence(shard_path.read_text())
    by_start = {rec["start"]: (idx, rec) for idx, rec in enumerate(doc["records"])}
    updated = set()

    new_windows = []
    for w in shard["windows"]:
        st = w["start"]
        if st not in by_start:
            new_windows.append(w)
            continue
        idx, rec = by_start[st]
        # Preserve the original RE-010-i3924-group-reloads entry verbatim (idempotent if re-run).
        prior = w["prior_candidate"] if "prior_candidate" in w else dict(w)
        unwind_entry = {
            "result": rec["unwind"]["result"],
            "record": rec["unwind"]["record"],
            "fde_bytes": rec["unwind"]["fde_bytes"],
            "lsda_bytes": rec["unwind"]["lsda_bytes"],
            "evidence": f"{PACKET_REL}/records.json",
        }
        ur.validate_unwind_record(unwind_entry, st, image)
        upgraded = {
            "id": rec["id"],
            "label": rec["label"],
            "start": rec["start"],
            "end": rec["end"],
            "component": "action-dispatch",
            "target": "node115",
            "target_body_sha256": rec["target_body_sha256"],
            "source_kind": "first-party clean-room rebuild",
            "source": {
                "path": f"{PACKET_REL}/bodies.bin",
                "encoding": "binary",
                "offset": rec["offset"],
                "length": rec["size"],
                "body_sha256": rec["source_body_sha256"],
            },
            "evidence": f"{PACKET_REL}/records.json",
            "boundary_basis": "Complete node #115 FDE and Rust 1.95.0 function with equal CIE, CFA, and LSDA",
            "relocations": {
                "path": f"{PACKET_REL}/records.json",
                "pointer": ["records", idx, "relocations"],
            },
            "unwind": unwind_entry,
            "prior_candidate": prior,
        }
        new_windows.append(upgraded)
        updated.add(st)

    if updated != set(by_start):
        raise ValueError(f"expected to update {sorted(by_start)}, updated {sorted(updated)}")

    check_zero_overlaps(new_windows, updated)
    shard["windows"] = new_windows
    shard_path.write_text(json.dumps(shard, indent=2) + "\n")

    # Update only our 2 new pins + the updated shard digest in research/byte-windows.json,
    # preserving existing key order to keep diffs minimal.
    index = bp.loads_evidence(index_path.read_text())
    ev = index["evidence_sha256"]
    ev[f"{PACKET_REL}/bodies.bin"] = digest(HERE / "bodies.bin")
    ev[f"{PACKET_REL}/records.json"] = digest(HERE / "records.json")
    ev[SHARD_REL] = digest(shard_path)
    index_path.write_text(json.dumps(index, separators=(",", ":")) + "\n")
    print(f"REGISTER OK: superseded {len(updated)} windows in {SHARD_REL} and pinned 3 digests in {INDEX_REL}")


if __name__ == "__main__":
    main()
