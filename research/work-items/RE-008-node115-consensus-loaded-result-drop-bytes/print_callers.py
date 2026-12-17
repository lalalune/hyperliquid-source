"""Print the direct callers of FDE 0x5860e10 (the only caller FDE of 0x57d99a0) and the consensus Location lines of their FDEs."""
import json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "tools"))
import rebuild as R
import x4_drain_reachability_static as x4
data = R.target_data()
closure = json.loads((ROOT / "research/work-items/RE-008-node115-consensus-closure/records.json").read_text())
loc = dict()
for fl in closure["files"]:
    for l in fl["locations"]:
        for k in l["referencing_fdes"]:
            loc.setdefault(k, set()).add(fl["path"].split("src/")[-1] + ":" + str(l["line"]))
_, fdes, _ = x4.fde_extents(data)
for c in R.direct_callers(data, 0x5860e10):
    f = [e for e in fdes if e["start"] <= c["pc"] < e["end"]]
    k = hex(f[0]["start"]) if f else "?"
    print("caller", hex(c["pc"]), "fde", k, sorted(loc.get(k, [])))
