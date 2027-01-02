"""Transport windows of the catalogue by FDE extent, raw equality, best unwind verdict and LSDA (#3911, #11364).
Run from the repository root: coverage.py [OUT.tsv]"""
import json,sys,collections
sys.path.insert(0,"tools")
import unwind_compare_115 as uc, unwind_registry as ur

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


t=uc.load_target()
m=ur.import_ledgers(t)
cat=json.load(open("research/catalogue/byte-coverage.json"), object_pairs_hook=_strict_object_pairs_264_2334)
c=collections.Counter(); rows=[]
for w in cat["windows"]:
    if w.get("target","node115")!="node115" or w.get("component")!="transport" or w.get("dependency"): continue
    f=t.fdes.get(w["start"])
    full = bool(f and f["end"]==w["end"])
    r=m.get(w["start"],{}).get("result","none")
    c[(full, w["raw_equal"], r, f is not None and f["lsda"] is not None)]+=1
    rows.append((hex(w["start"]),w["end"]-w["start"],full,w["raw_equal"],r, f is not None and f["lsda"] is not None))
for k,v in sorted(c.items(),key=str): print(k,v)
if len(sys.argv)>1: open(sys.argv[1],"w").write("\n".join("\t".join(map(str,r)) for r in rows))
