"""Report separate catalogue coverage of helper mismatches, without credit."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
report = json.loads((HERE / "census.json").read_bytes())
windows = json.loads((HERE.parents[2] / "research/catalogue/byte-coverage.json").read_bytes())["windows"]
print("node #115", report["target_sha256"])
for row in report["records"]:
    print(hex(row["start"]), "separately qualified helpers differing in the drop build")
    gaps = {int(a, 16): h for a, h in row["helpers"].items() if not h["masked_equal"]}
    assert len(gaps) == 14
    for a, info in sorted(gaps.items()):
        w, = [w for w in windows if w["start"] == a and w["end"] == a + info["target"]
              and w["target_body_sha256"] == info["target_sha256"] and w["relocation_qualified"]]
        print(hex(a), info["compiled"], info["target"], w["id"], w["raw_equal_bytes"], "raw")
