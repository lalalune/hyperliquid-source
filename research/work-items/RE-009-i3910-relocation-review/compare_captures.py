"""Compare a new extraction to the frozen compiler sections across build directories."""
import json
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
assert __debug__


def label(name):
    value = re.sub(r"17h[0-9a-f]{16}E", "E", name)
    value = re.sub(r"\.llvm\.\d+$", "", value)
    return re.sub(r"anon\.[0-9a-f]{32}\.", "anon.", value)


def canonical(row):
    # Keep each symbol's alias partition even if its mangling changes.
    out = {k: v for k, v in row.items() if k not in ("object", "object_sha256", "section", "fields")}
    out["section"] = label(row["section"])
    seen = {}
    out["fields"] = [[o, t, a, label(s), seen.setdefault(s, len(seen))]
                     for o, t, a, s in row["fields"]]
    return out


for mode in ("pair", "storage-abci", "db-cgu", "display", "literals", "literal-control", "shell"):
    path = Path(mode + ".json")
    saved = json.loads((HERE/path).read_bytes())
    fresh = json.loads(path.read_bytes())
    assert fresh.keys() == saved.keys()
    for pc, candidate in fresh.items():
        prior = saved[pc]
        assert canonical(candidate) == canonical(prior), (mode, pc, "changed compiler evidence")
        print(mode, pc, "body, field triples, normalized labels and aliases agree",
              "raw labels equal", candidate["fields"] == prior["fields"],
              "entire object equal", candidate["object_sha256"] == prior["object_sha256"])
