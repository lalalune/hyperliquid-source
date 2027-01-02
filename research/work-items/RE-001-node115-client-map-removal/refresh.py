"""RE-001 #3929. Update the eight-way caller inventory after the map comparisons.
Adapted from RE-001-node115-consensus-read-drop/refresh.py (MIT).
"""
from pathlib import Path
from collections import Counter, defaultdict
from functools import lru_cache
import json,csv,sys,subprocess
sys.path[:0]=['tools','research/work-items/RE-001-node115-consensus-timeout-chain']
import compare_chain as c
from byte_progress import load_registry,compare
BASE = "669267a1a02baa116c3a37032a81c2fa3d4839db"

@lru_cache(maxsize=16)
def fetch(path):
    q=Path(path)
    data=q.read_bytes() if q.is_file() else b''
    if c.sha(data)!=pins[path]:
        data=subprocess.check_output(["git","show",BASE+":"+path])
    if not (c.sha(data)==pins[path]):
        raise AssertionError()
    return data

@lru_cache(maxsize=4)
def doc(path):
    return json.loads(fetch(path))

def check(r):
    a,e=r['start'],r['end']
    t=c.read(img,a,e-a)
    if not (c.sha(t)==r['target_body_sha256']):
        raise AssertionError()
    s=r['source']
    x=fetch(s['path'])
    if s['encoding']=='hex':
        x=bytes.fromhex(x.decode())
    else:
        if not (s['encoding']=='binary'):
            raise AssertionError()
    off=s.get('offset',0)
    x=x[off:off+s.get('length',e-a)]
    if not (c.sha(x)==s['body_sha256']):
        raise AssertionError()
    if r.get('comparison_mode')=='extent-mismatch':
        if not (len(x)!=len(t) and not r.get('relocations')):
            raise AssertionError()
        return 'extent',len(x),0,0
    rel=r.get('relocations')
    v=[]
    if rel:
        v=doc(rel['path'])
        for key in rel['pointer']:
            v=v[key]
        if isinstance(v,dict):
            v=[v]
    u=compare(x,t,v)
    if not (u["relocation_qualified"]):
        raise AssertionError()
    return c.inv.status(u),len(x),u['raw_equal_bytes'],u['non_relocation_bytes']

if not (__debug__):
    raise AssertionError()
index, roster, output = map(Path, sys.argv[1:])
output.mkdir(parents=True, exist_ok=True)
if not (c.sha(roster.read_bytes()) == "746a977d33a77427606be7f7ad321098847c24ab3ea1e42991d7df7828152b97"):
    raise AssertionError()
img=c.Image(c.TARGET.read_bytes())
if not (c.sha(img.data)==c.SHA):
    raise AssertionError()
ends=dict(c.load_fdes(img.data))
reg=load_registry(index)
print("node 115", c.SHA)
digest = c.sha(json.dumps(reg, sort_keys=True, separators=(",",":")).encode())
if not (digest == "c2e071bc68833339eb7fa269741e043b3abcf330ca33c59482497d16a71bb45b"):
    raise AssertionError()
print("registry", BASE, digest)
pins=reg['evidence_sha256']
w={r['start']:r for r in reg['windows'] if r['target']=='node115'}
prior={int(r['start'],16):r for r in csv.DictReader(roster.open(),delimiter='\t')}
comps={r['component'] for r in prior.values()}
rows={}
for a,r in w.items():
    if a in prior or (r['component'] in comps and not r.get('dependency')):
        if not (not r.get('dependency')):
            raise AssertionError()
        rows[a]=check(r)
mapped,entries,literals=c.inv.mapping(img,ends)
edges,inc,loc,paths,strings,slots,used,unresolved,indirect,family,strict=c.inv.graph(img,ends,literals)
extra={a for a in rows if a not in prior and ends.get(a)==w[a]['end']}

# Full windows only. Reject the known interior suffix as a new member.
partial = {a for a in rows if w[a]['end'] != ends.get(a)}
if not (partial == {0x141b1ff}):
    raise AssertionError()
if not (0x141b1e0 in prior and ends[0x141b1e0] == w[0x141b1ff]['end'] == 0x141b3a3):
    raise AssertionError()
if not (prior[0x141b1e0]['status'] == "reloc"):
    raise AssertionError()
print("interior", hex(0x141b1ff), w[0x141b1ff]['id'], rows[0x141b1ff])

here = Path(__file__).resolve().parent
from compare_removal import REMOVE, links
packet = json.loads((here/"records.json").read_bytes())
if not (packet["target"]==c.SHA):
    raise AssertionError()
if not (len(extra)==33 and all(inc[a] for a in extra)):
    raise AssertionError()
if not (not {a for a in rows if w[a]["component"] not in comps}):
    raise AssertionError()
held = set()
for directory in (here, here.parent/"RE-001-node115-client-value-drops"):
    with (directory/"members.tsv").open() as f:
        for r in csv.DictReader(f,delimiter="\t"):
            if "hold-consensus" in (r.get("role"),r.get("prior_review")):
                a = int(r["start"],16)
                if not (a not in held and prior[a]["component"]=="consensus"):
                    raise AssertionError()
                if not (a in rows and rows[a][0]=="reloc" and len(inc[a])==1):
                    raise AssertionError()
                held.add(a)
if not (len(held)==10 and REMOVE not in prior and REMOVE not in w):
    raise AssertionError()
if not (inc[REMOVE]=={0x5a63100,0x5a6e1e0}):
    raise AssertionError()
if not ({prior[a]["component"] for a in inc[REMOVE]}=={"node-runtime"}):
    raise AssertionError()
proof = packet["windows"][hex(REMOVE)]
if not (proof["target"]==c.read(img,REMOVE,640).hex()):
    raise AssertionError()
if not (proof["links"]==links[REMOVE] and proof["bound"]==[REMOVE]):
    raise AssertionError()
if not ((proof["raw"],proof["fixed"])==(602,596)):
    raise AssertionError()
members = (prior.keys() | extra | {REMOVE}) - held
if not (len(members)==10342):
    raise AssertionError()
relative = defaultdict(set)
for slot, fn in img.relative.items():
    if fn in members:
        relative[fn].add(slot)
if not (all(slots[a] <= relative[a] for a in members)):
    raise AssertionError()
print("held consensus cleanup",*[hex(a) for a in sorted(held)])
print("packet additions",hex(REMOVE))
print("registry-only additions",*[hex(a) for a in sorted(extra)])

# Packet-only shared helpers must not appear as unexplored destinations.
helpers = set(links) - {REMOVE}
for suffix in ("client-value-drops","client-arc-owners"):
    data = json.loads((here.parent/("RE-001-node115-"+suffix)/"records.json").read_bytes())
    if not (data["target"]==c.SHA):
        raise AssertionError()
    for key,r in data["windows"].items():
        a = int(key,16)
        if not (a not in helpers and a not in members):
            raise AssertionError()
        if not (r["end"]==ends[a] and r["target"]==c.read(img,a,ends[a]-a).hex()):
            raise AssertionError()
        helpers.add(a)
if not (len(helpers)==39):
    raise AssertionError()

def label(d):
    if d in members:
        return "review"
    if d in held:
        return "held-cleanup"
    if d in w:
        return w[d].get("dependency", "other/" + w[d]["component"])
    if d in helpers:
        return "packet helper"
    return "unregistered"

print("recompared", len(rows), sorted(Counter(x[0] for x in rows.values()).items()))
print("new", len(extra), "incoming", sum(bool(inc[a]) for a in extra),
      "relative", sum(bool(relative[a]) for a in extra), "locations", sum(bool(loc[a]) for a in extra))
counts = defaultdict(Counter)
sizes = Counter()
boundary = defaultdict(set)
changed = Counter()
readers = Counter()
last = 0
with (output/"review.tsv").open("w") as out, (output/"edges.jsonl").open("w") as refs:
    tab = csv.writer(out, delimiter="\t", lineterminator="\n")
    tab.writerow(["start","end","component","status","basis","evidence","registry_owner",
                  "source_size","raw_bytes","fixed_bytes","incoming","slots","locations",
                  "family","same_references","unresolved","indirect"])
    for a in sorted(members):
        if not (last <= a < ends[a]):
            raise AssertionError()
        last = ends[a]
        prev = prior.get(a)
        owner = prev["component"] if prev else ("foundation" if a==REMOVE else w[a]["component"])
        basis = prev["basis"] if prev else "additional registry"
        if a==REMOVE:
            basis = "two gossip callers"
            status,key,reg_owner = "reloc",here.name+"/records.json","-"
            size,raw,fixed = 640,proof["raw"],proof["fixed"]
        elif a in rows:
            status, size, raw, fixed = rows[a]
            item = w[a]
            key, reg_owner = item["id"], item["component"]
            if owner != reg_owner:
                if not (basis == "reader-from-" + reg_owner and owner == "foundation"):
                    raise AssertionError()
                readers[reg_owner] += 1
            if prev and status != prev["status"]:
                if not (prev["status"] == "open" and status in ("raw", "reloc")):
                    raise AssertionError()
                changed[owner] += 1
            if status == "extent":
                raw = fixed = "-"
        else:
            status, key = prev["status"], prev["evidence"]
            reg_owner = size = raw = fixed = "-"
        counts[owner][status] += 1
        sizes[owner] += last - a
        tab.writerow([hex(a), hex(last), owner, status, basis, key, reg_owner, size, raw, fixed,
                      len(inc[a]), len(relative[a]), len(loc[a]), hex(family[a]), hex(strict[a]),
                      unresolved[a], indirect[a]])
        outgoing = sorted(edges[a])
        incoming = sorted((src, pc, k, slot) for src in inc[a]
                          for pc,k,d,slot in edges[src] if d == a)
        for pc,k,d,slot in outgoing:
            if d not in members:
                boundary[label(d)].add(d)
        record = dict(start=a, incoming=incoming, outgoing=outgoing, slots=sorted(relative[a]), relro=sorted(slots[a]),
                      locations=sorted(loc[a]), literals=sorted(strings[a]), entries=sorted(entries[a]))
        refs.write(json.dumps(record, sort_keys=True, separators=(",",":")) + "\n")
if not (readers == Counter(transport=5, **{"node-runtime":3})):
    raise AssertionError()
if not (changed == Counter(foundation=1)):
    raise AssertionError()
print("new comparisons on previously open intervals", sorted(changed.items()))
for owner, n in sorted(counts.items()):
    print(owner, sum(n.values()), sizes[owner], sorted(n.items()))
if not (sum(counts.values(),Counter())==Counter(extent=23,open=206,placed=2,raw=1379,reloc=8732)):
    raise AssertionError()
if not (sum(sizes.values())==7011348):
    raise AssertionError()
print("packet-only helper destinations",*[hex(a) for a in sorted(boundary["packet helper"])])
print("total", len(members), sum(sizes.values()), sorted(sum(counts.values(), Counter()).items()))
print("edge boundary", sorted((key,len(values)) for key,values in boundary.items()))
print("reference families", len({strict[a] for a in members}),
      "unresolved", sum(unresolved[a] for a in members), "indirect", sum(indirect[a] for a in members))
with (output/"review.tsv").open() as f, (output/"changes.tsv").open("w") as out:
    fieldnames = ["change","start","end","component","status","evidence"]
    tab = csv.writer(out,delimiter="\t",lineterminator="\n")
    tab.writerow(fieldnames)
    for r in csv.DictReader(f,delimiter="\t"):
        a = int(r["start"],16)
        if a not in prior or prior[a]["status"]!=r["status"]:
            tab.writerow(["add" if a not in prior else "compare",*[r[k] for k in fieldnames[1:]]])
    for a in sorted(held):
        tab.writerow(["hold",*[prior[a][k] for k in fieldnames[1:]]])
for name in ("review.tsv", "edges.jsonl", "changes.tsv"):
    print(name, c.sha((output/name).read_bytes()))
