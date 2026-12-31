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
    for mode, starts in [("paths/6", [0x15623e0]), ("paths/5", [0x15623e0]),
                         ("extra", [0x1538460,0x153dd10,0x2a02000])]:
        with tempfile.TemporaryDirectory() as tmp:
            for file, buf in data(archive):
                path = Path(file)
                if str(path.parent) == mode and path.name.startswith(("driver.","probe.")):
                    (Path(tmp)/path.name).write_bytes(buf)
            records = refs.windows(tmp,target,starts,None)
        refs.require(sorted(int(w["start"],16) for w in records) == starts, "compiler group")
        for item in records:
            item["harness"] = "numeric37-"+mode.replace("/","-")
            verify.check(target,item)
            missing = [(f["offset"], f["class"], f["compiled"].get("size")) for f in item["fields"]
                       if f["class"] not in refs.SAME]
            print(item["harness"],item["start"],missing)
        rows.extend(records)
    print("All groups",verify.summary(rows))
    print("Best per window",verify.summary(refs.best(rows)))
    return rows


if __name__ == "__main__":
    records = capture(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(json.dumps(records,indent=2, sort_keys=True)+"\n")
