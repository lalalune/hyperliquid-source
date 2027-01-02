"""Print first-party Locations, callers and first-party callees of given functions. Run from the repository root.
--users also prints how many functions reference each of those Locations."""
import sys, json
sys.path.insert(0, "research/work-items/RE-001-node115-fde-component-ownership")
import ownership as O
img,fd,rows=O.graph(4); ext=dict(fd); loc=img.locations()
W={}
import glob

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


for p in ["research/byte-windows.json"]+glob.glob("research/byte-windows/*.json"):
    for w in json.load(open(p), object_pairs_hook=_strict_object_pairs_265_0004).get("windows",[]):
        if w["target"]=="node115": W[w["start"]]=(w["component"],w.get("dependency"),w["label"][:70])
D={r[0]:r for r in rows}
import struct
def locs(s):
    out=[]
    for r in D[s][3]:
        if r in loc and "/rustc/" not in loc[r] and "registry" not in loc[r]:
            out.append((loc[r],)+struct.unpack("<II",img.data[img.offset(r)+16:img.offset(r)+24]))
    return sorted(out)
USERS="--users" in sys.argv
def users(s):
    out=[]
    for r in D[s][3]:
        if r in loc and "/rustc/" not in loc[r] and "registry" not in loc[r]:
            out.append((loc[r],)+struct.unpack("<II",img.data[img.offset(r)+16:img.offset(r)+24])+(sum(r in x[3] for x in rows),))
    return sorted(out)
for a in [x for x in sys.argv[1:] if x!="--users"]:
    s=int(a,16); print("==",a,ext[s]-s); print(" locations",locs(s))
    if USERS: print(" functions using each location",users(s))
    for r in rows:
        if s in r[1]|r[2]: print("  caller",hex(r[0]),ext[r[0]]-r[0],W.get(r[0]),locs(r[0])[:4])
    c=[t for t in D[s][1]|D[s][2] if t in W and W[t][0] in ("abci","node-runtime") and not W[t][1]]
    print("  first-party callees",[(hex(t),W[t][0],W[t][2][:50]) for t in sorted(c)][:12])
