"""Independent storage-reference-check classification for the non-TLS list completion."""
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
    with tempfile.TemporaryDirectory() as tmp:
        for file,buf in data(archive):
            path = Path(file)
            if str(path.parent)=="lists" and path.name.startswith("hl_i3929_tr2_bin-"):
                (Path(tmp)/path.name).write_bytes(buf)
        rows = refs.windows(tmp,target,[0x35c3a40],None)
    record, = rows
    record["harness"] = "rayon40-lists"
    verify.check(target,record)
    refs.require(len(record["fields"])==7 and all(f["class"] in refs.SAME for f in record["fields"]),
                 "missing reference")
    print(verify.summary(rows))
    return rows


if __name__=="__main__":
    rows = capture(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(json.dumps(rows,indent=2, sort_keys=True)+"\n")
