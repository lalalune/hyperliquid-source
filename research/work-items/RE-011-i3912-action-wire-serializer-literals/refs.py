"""Open .rodata constants of the action-wire data inventory: references by consumer evidence packet, and how many this packet covers."""
import json,csv,sys,collections,struct,bisect
sys.path.insert(0,"research/work-items/RE-001-node115-fde-component-ownership")
import ownership

def _strict_object_pairs_266_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


P="research/work-items/RE-010-node115-action-wire-data-inventory/"
o={int(r["address"],16) for r in csv.DictReader(open(P+"coverage.tsv"),delimiter="\t") if r["kind"]=="constant" and r["window"]=="open"}
mine={int(r["start_va"],16) for r in csv.DictReader(open(P+"functions.tsv"),delimiter="\t") if r["set"] in "ABMC"}
img,fdes,rows=ownership.graph(4)
ev={}
for root in ("research/byte-windows.json",):
  r=json.load(open(root), object_pairs_hook=_strict_object_pairs_266_0034)
  for p in [root,*r.get("shards",[])]:
    for x in json.load(open(p), object_pairs_hook=_strict_object_pairs_266_0034).get("windows") or []:
      if x.get("target")=="node115": ev[x["start"]]=(x.get("evidence") or x.get("source") or x["id"])
by=collections.Counter(); byb=collections.defaultdict(list)
for start,_,_,drefs,_ in rows:
  if start in mine:
    for a in drefs:
      if a in o:
        e=ev.get(start,"?"); e=e if isinstance(e,str) else json.dumps(e)[:80]
        k="/".join(e.split("/")[:3]) if "/" in e else e[:60]
        by[k]+=1; byb[k].append(a)
print("open .rodata constants of the data inventory:",len(o))
print("references to them by consumer evidence packet (top 12):")
for k,v in by.most_common(12): print(v,k)
r=json.load(open("research/work-items/RE-011-i3912-action-wire-serializer-literals/records.json"), object_pairs_hook=_strict_object_pairs_266_0034)["sections"]
hit=[x for x in r if any(int(x["va"],16)<=a<int(x["va"],16)+x["size"] for a in o)]
print("sections of this packet that contain an open constant:",len(hit),"bytes",sum(x["size"] for x in hit))
