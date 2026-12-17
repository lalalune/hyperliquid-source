"""Report which registered node115 windows own each callee, vtable poll and destructor named in dispatcher-map.json."""
import sys,json,bisect
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry
from collections import Counter
m = json.load(open(Path(__file__).resolve().parent / "dispatcher-map.json"))
ws = [w for w in load_registry(ROOT)["windows"] if w.get("target") == "node115"]
iv = sorted((w["start"], w["end"], w["component"]) for w in ws)
st = [a for a, _, _ in iv]
def own(a):
    i = bisect.bisect_right(st, a) - 1
    return iv[i][2] if i >= 0 and a in range(iv[i][0], iv[i][1]) else None
addrs = set()
for a in m["arms"]:
    addrs |= set(int(c, 16) for c in a["calls"])
    for v in a["vtables"]:
        addrs |= set([int(v["drop"], 16), int(v["poll"], 16)])
for d in m["drop_states"]:
    for x in d["actions"]:
        if x.startswith(("jmp 0x", "call 0x")):
            addrs.add(int(x.split()[1], 16))
    if d["resume_call"] and d["resume_call"].startswith("0x"):
        addrs.add(int(d["resume_call"], 16))
print(len(addrs), Counter(own(a) for a in addrs))
print("unowned", [hex(a) for a in sorted(addrs) if own(a) is None])
print("other", [(hex(a), own(a)) for a in sorted(addrs) if own(a) not in (None, "info-api")])
