"""Classify the full compiled groups after an independent holdout placement."""
from pathlib import Path
import json
import sys
import tempfile

from objects import data
sys.path.insert(0, "research/work-items/RE-009-i3910-storage-reference-check")
import verify
import refs


def capture(archive):
    target = refs.Target()
    rows = []
    for mode, starts in [("late",[0x153f470,0x1540a40]), ("extra",[0x2304910,0x5963570,0x5c3e4f0])]:
        with tempfile.TemporaryDirectory() as tmp:
            for file, buf in data(archive):
                path = Path(file)
                if str(path.parent) == mode and path.name.startswith(("hl-","probe.")):
                    (Path(tmp)/path.name).write_bytes(buf)
            records = refs.windows(tmp,target,starts,None)
        expected = starts + ([0x1540a40] if mode=="late" else [])
        refs.require(sorted(int(w["start"],16) for w in records)==expected,"compiler group")
        for item in records:
            duplicate = "SpecFromIterNested" in item["symbol"]
            item["harness"] = "grow39-"+mode+("-nested" if duplicate else "")
            verify.check(target,item)
            missing = [(f["offset"], f["class"], f["compiled"].get("size")) for f in item["fields"]
                       if f["class"] not in refs.SAME]
            print(item["harness"],item["start"],missing)
        rows.extend(records)
    print("All groups",verify.summary(rows))
    print("Selected per window",verify.summary([r for r in rows if not r["harness"].endswith("-nested")]))
    return rows


if __name__ == "__main__":
    records = capture(Path(sys.argv[1]))
    for name,alias in [("records.json",False),("nested.json",True)]:
        subset = [r for r in records if r["harness"].endswith("-nested")==alias]
        (Path(sys.argv[2])/name).write_text(json.dumps(subset,indent=2)+"\n", encoding="utf-8")
