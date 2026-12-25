import json
from collections import Counter
W=[w for w in json.load(open("work/r/W.json")) if not w.get("dependency")]
A={w["start"]:w for w in W}
u={int(l.split("\t")[0],16):l.split("\t")[2] for l in open("work/pr/research/work-items/RE-004-node115-fees-unwind/results.tsv").read().splitlines()[1:]}
print("registry first-party fees",len(A),"unwind rows (new)",len(u),Counter(u.values()))
inv=[l.split("\t") for l in open("research/work-items/RE-004-node115-fees-function-inventory/inventory.tsv").read().splitlines()]
print(inv[0],len(inv)-1); I={int(r[0],16) for r in inv[1:]}
print("registry not in inventory:"); [print("  ",hex(a),A[a]["end"]-a,A[a]["id"],A[a]["label"][:110]) for a in sorted(set(A)-I)]
print("inventory not in registry:",[hex(a) for a in sorted(I-set(A))])
