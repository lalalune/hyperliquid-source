"""Join the complete dispatch FDE list to the current digest-checked registry."""
from collections import Counter
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def main():
    packet = HERE.with_name("RE-010-node115-action-dispatch-closure")
    records = json.loads((packet / "records.json").read_bytes())
    components = json.loads((ROOT / "research/components.json").read_bytes())["components"]
    coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
    if coverage["targets"]["node115"]["sha256"] != SHA:
        raise ValueError("wrong artifact")
    windows = {(r["start"], r["end"]): r for r in coverage["windows"] if r["target"] == "node115"}
    unequal = {(r["start"], r["end"]): r for r in coverage.get("extent_mismatches", [])
               if r["target"] == "node115"}
    count, sizes, seen = Counter(), Counter(), set()
    print(HERE.name, SHA)
    print("group start end bytes status attribution window")
    for group, entries in records.items():
        if not group.endswith("_fdes"):
            continue
        for entry in entries:
            pair = int(entry["start"], 16), int(entry["end"], 16)
            if pair in seen or pair[1] - pair[0] != entry["size"]:
                raise ValueError("duplicate or malformed FDE")
            seen.add(pair)
            w = windows.get(pair)
            if not w:
                w = unequal.get(pair)
                status = "unequal-size" if w else "unregistered"
            elif w["raw_equal"]:
                status = "raw"
            elif w["relocation_qualified"]:
                status = "qualified"
            else:
                status = "difference"
            count[status] += 1
            sizes[status] += entry["size"]
            print(group, entry["start"], entry["end"], entry["size"], status,
                  w.get("dependency", "first-party") if w else "-", w["id"] if w else "-")
    if len(seen) != 105 or sum(sizes.values()) != 138081:
        raise ValueError("closure denominator changed")
    for status in ("raw", "qualified", "difference", "unequal-size", "unregistered"):
        print(status, count[status], sizes[status])


if __name__ == "__main__":
    main()
