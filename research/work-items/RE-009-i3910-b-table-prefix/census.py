"""Measure the current upper storage registry against actual FDEs and candidate inventories."""
import csv
import gzip
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-i3910-storage-residual-fdes"))
import residual
from fde_extents import eh_frame_records


def main():
    data = (residual.ROOT / residual.TARGET).read_bytes()
    if residual.sha(data) != residual.TARGET_SHA256:
        raise ValueError("wrong target")
    print(residual.TARGET_SHA256)
    ends = {r["start"]: r["end"] for r in eh_frame_records(data)[1] if r["start"] >= 0x4000000}
    candidates = {}

    def add(a, b, origin):
        if a >= 0x4000000:
            if ends[a] != b:
                raise ValueError(f"{a:#x} differs from FDE")
            candidates.setdefault(a, []).append(origin)

    with (HERE.parent / "RE-009-node115-storage-mapped-inventory/inventory.tsv").open() as f:
        for r in csv.DictReader(f, delimiter="\t"):
            add(int(r["start"], 16), int(r["end"], 16), "mapped")
    for start, end, _ in residual.storage_disjoint():
        add(start, end, "disjoint")
    table = HERE.parent / "RE-001-node115-function-owners/owners.tsv.gz"
    if table.exists() and table.read_bytes()[:2] == b"\x1f\x8b":
        with gzip.open(table, "rt") as f:
            for r in csv.DictReader(f, delimiter="\t"):
                if r["owner"] == "component:storage":
                    add(int(r["start_va"], 16), int(r["end_va"], 16), "owner-"+r["class"])
    else:
        print("optional owner inventory unavailable")
    aligned = {}
    storage, mismatches = [], []
    for r in residual.load_registry(residual.ROOT)["windows"]:
        s = r["start"]
        if r["target"] != "node115" or s < 0x4000000:
            continue
        exact = ends.get(s) == r["end"] and r.get("comparison_mode") != "extent-mismatch"
        if exact:
            aligned[s] = r["id"]
        if r["component"] == "storage":
            storage.append(s)
            if not exact:
                mismatches.append(hex(s))
    print("upper registrations", len(storage), "extent mismatches", mismatches)
    missing = sorted(candidates.keys() - aligned.keys())
    print("candidate union", len(candidates), "uncovered", len(missing),
          "bytes", sum(ends[s]-s for s in missing))
    for s in missing:
        print(f"{s:#x}..{ends[s]:#x}", ends[s]-s, *candidates[s])


if __name__ == "__main__":
    main()
