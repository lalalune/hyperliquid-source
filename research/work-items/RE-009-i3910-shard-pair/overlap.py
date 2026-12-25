"""Read-only overlap audit of the two predicates, their frames and panic Locations."""
from pathlib import Path
from subprocess import PIPE, Popen
import json
import re
import sys

assert __debug__
D = Path(__file__).resolve().parent
record = json.loads((D / "records.json").read_text())
probe = {}
for row in record["records"]:
    probe[row["start"]] = (row["end"], "predicate")
    f = row["frame"]
    probe[f["address"]] = (f["address"]+f["size"], "unwind")
    for field in row["fields"]:
        if field["kind"] == 2:
            a = field["base"]
            probe[a] = (a+24, "Location")
assert len(probe) == 14
# A historical review uses only the supplied local revision. No fetching.
proc = None
if len(sys.argv) == 2:
    rev = sys.argv[1]
    assert re.fullmatch("[a-f0-9]{40}", rev)
    proc = Popen(["git", "--no-optional-locks", "cat-file", "--batch"], stdin=PIPE, stdout=PIPE)


def read(path):
    if proc is None:
        return json.loads(Path(path).read_bytes())
    proc.stdin.write((rev+":"+path+"\n").encode())
    proc.stdin.flush()
    _, kind, length = proc.stdout.readline().split()
    assert kind == b"blob"
    raw = proc.stdout.read(int(length))
    assert proc.stdout.read(1) == b"\n"
    return json.loads(raw)


counts = {"windows": 0, "data_windows": 0}
hits = {}
for index in ("research/byte-windows.json", "research/data-windows.json"):
    root = read(index)
    for path in [index]+root["shards"]:
        doc = read(path)
        for field in counts:
            for w in doc.get(field, []):
                if w["target"] != "node115":
                    continue
                counts[field] += 1
                i = w["start"] if field == "windows" else w["address"]
                j = w["end"] if field == "windows" else i+w["size"]
                for a, (end, label) in probe.items():
                    if i < end and a < j:
                        assert (i, j) == (a, end) and a not in hits
                        hits[i] = (w["id"], path, w["target_body_sha256"] == w["source"]["body_sha256"])
if proc:
    proc.stdin.close()
    assert proc.wait() == 0
print("revision", rev if proc else "workspace", counts)
for a, (end, label) in sorted(probe.items()):
    print(hex(a), end-a, label, *hits.get(a, ("uncovered",)))
    if label == "unwind":
        if a in hits:
            assert hits[a][0] == f"node115-storage-shard-pair-{a:x}"
    else:
        assert a in hits
