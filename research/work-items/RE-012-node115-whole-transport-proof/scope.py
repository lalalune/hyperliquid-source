"""Snapshot reconciliation only. Counts may change after registration."""
import csv
import json
from collections import Counter
from pathlib import Path

catalogue = json.loads(Path("research/catalogue/byte-coverage.json").read_text())
windows = {(r["start"], r["end"]): r for r in catalogue["windows"]}
mismatches = {(r["start"], r["end"]) for r in catalogue["extent_mismatches"]}
counts, sizes = Counter(), Counter()
path = Path(__file__).resolve().parent.parent / "RE-012-node115-transport-mapped-inventory"
with (path / "inventory.tsv").open() as stream:
    for row in csv.DictReader(stream, delimiter="\t"):
        start, end = int(row["start"], 16), int(row["end"], 16)
        window = windows.get((start, end))
        if window:
            if window["target_body_sha256"] != row["sha256"]:
                raise ValueError(hex(start))
            key = window["component"] + (" raw" if window["raw_equal_bytes"] == end-start
                                         else " partial")
        else:
            key = "extent mismatch" if (start, end) in mismatches else "no exact window"
        counts[key] += 1
        sizes[key] += end - start
for key in sorted(counts):
    print(key, counts[key], sizes[key])
for addr in (0x4e47900, 0x5aa3e60, 0x4e51960, 0x5b0c670, 0x4f152a0, 0x4fcac10):
    for (start, end), w in windows.items():
        if start == addr:
            print(hex(addr), w["component"], w["id"], w["raw_equal_bytes"], end - start)
            break
    else:
        print(hex(addr), "no registered start")
