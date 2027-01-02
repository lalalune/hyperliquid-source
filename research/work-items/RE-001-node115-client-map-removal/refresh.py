"""RE-001 #3929. Update the eight-way caller inventory after the map comparisons.
Adapted from RE-001-node115-consensus-read-drop/refresh.py (MIT).
"""
from pathlib import Path
from collections import Counter, defaultdict
from functools import lru_cache
import json,csv,sys,subprocess


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)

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
    assert c.sha(data)==pins[path]
    return data

@lru_cache(maxsize=4)
def doc(path):
    return json.loads(fetch(path))

def check(r):
    a,e=r['start'],r['end']
    t=c.read(img,a,e-a)
    assert c.sha(t)==r['target_body_sha256']
    s=r['source']
    x=fetch(s['path'])
    if s['encoding']=='hex':
        x=bytes.fromhex(x.decode())
    else:
        assert s['encoding']=='binary'
    off=s.get('offset',0)
    x=x[off:off+s.get('length',e-a)]
    assert c.sha(x)==s['body_sha256']
    if r.get('comparison_mode')=='extent-mismatch':
        assert len(x)!=len(t) and not r.get('relocations')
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
    assert u["relocation_qualified"]
    return c.inv.status(u),len(x),u['raw_equal_bytes'],u['non_relocation_bytes']

assert __debug__
index, roster, output = map(Path, sys.argv[1:])
output.mkdir(parents=True, exist_ok=True)
assert c.sha(roster.read_bytes()) == "746a977d33a77427606be7f7ad321098847c24ab3ea1e42991d7df7828152b97"
img=c.Image(c.TARGET.read_bytes())
assert c.sha(img.data)==c.SHA
ends=dict(c.load_fdes(img.data))
reg=load_registry(index)
print("node 115", c.SHA)
digest = c.sha(json.dumps(reg, sort_keys=True, separators=(",",":")).encode())
assert digest == "c2e071bc68833339eb7fa269741e043b3abcf330ca33c59482497d16a71bb45b"
print("registry", BASE, digest)
pins=reg['evidence_sha256']
w={r['start']:r for r in reg['windows'] if r['target']=='node115'}
prior={int(r['start'],16):r for r in csv.DictReader(roster.open(),delimiter='\t')}
comps={r['component'] for r in prior.values()}
rows={}
for a,r in w.items():
    if a in prior or (r['component'] in comps and not r.get('dependency')):
        assert not r.get('dependency')
        rows[a]=check(r)
mapped,entries,literals=c.inv.mapping(img,ends)
edges,inc,loc,paths,strings,slots,used,unresolved,indirect,family,strict=c.inv.graph(img,ends,literals)
extra={a for a in rows if a not in prior and ends.get(a)==w[a]['end']}

# Full windows only. Reject the known interior suffix as a new member.
partial = {a for a in rows if w[a]['end'] != ends.get(a)}
assert partial == {0x141b1ff}
assert 0x141b1e0 in prior and ends[0x141b1e0] == w[0x141b1ff]['end'] == 0x141b3a3
assert prior[0x141b1e0]['status'] == "reloc"
print("interior", hex(0x141b1ff), w[0x141b1ff]['id'], rows[0x141b1ff])

here = Path(__file__).resolve().parent
from compare_removal import REMOVE, links
packet = json.loads((here/"records.json").read_bytes())
assert packet["target"]==c.SHA
assert len(extra)==33 and all(inc[a] for a in extra)
assert not {a for a in rows if w[a]["component"] not in comps}
held = set()
for directory in (here, here.parent/"RE-001-node115-client-value-drops"):
    with (directory/"members.tsv").open() as f:
        for r in csv.DictReader(f,delimiter="\t"):
            if "hold-consensus" in (r.get("role"),r.get("prior_review")):
                a = int(r["start"],16)
                assert a not in held and prior[a]["component"]=="consensus"
                assert a in rows and rows[a][0]=="reloc" and len(inc[a])==1
                held.add(a)
assert len(held)==10 and REMOVE not in prior and REMOVE not in w
assert inc[REMOVE]=={0x5a63100,0x5a6e1e0}
assert {prior[a]["component"] for a in inc[REMOVE]}=={"node-runtime"}
proof = packet["windows"][hex(REMOVE)]
assert proof["target"]==c.read(img,REMOVE,640).hex()
assert proof["links"]==links[REMOVE] and proof["bound"]==[REMOVE]
assert (proof["raw"],proof["fixed"])==(602,596)
members = (prior.keys() | extra | {REMOVE}) - held
assert len(members)==10342
relative = defaultdict(set)
for slot, fn in img.relative.items():
    if fn in members:
        relative[fn].add(slot)
assert _strict_all(slots[a] <= relative[a] for a in members)
print("held consensus cleanup",*[hex(a) for a in sorted(held)])
print("packet additions",hex(REMOVE))
print("registry-only additions",*[hex(a) for a in sorted(extra)])

# Packet-only shared helpers must not appear as unexplored destinations.
helpers = set(links) - {REMOVE}
for suffix in ("client-value-drops","client-arc-owners"):
    data = json.loads((here.parent/("RE-001-node115-"+suffix)/"records.json").read_bytes())
    assert data["target"]==c.SHA
    for key,r in data["windows"].items():
        a = int(key,16)
        assert a not in helpers and a not in members
        assert r["end"]==ends[a] and r["target"]==c.read(img,a,ends[a]-a).hex()
        helpers.add(a)
assert len(helpers)==39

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
        assert last <= a < ends[a]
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
                assert basis == "reader-from-" + reg_owner and owner == "foundation"
                readers[reg_owner] += 1
            if prev and status != prev["status"]:
                assert prev["status"] == "open" and status in ("raw", "reloc")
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
assert readers == Counter(transport=5, **{"node-runtime":3})
assert changed == Counter(foundation=1)
print("new comparisons on previously open intervals", sorted(changed.items()))
for owner, n in sorted(counts.items()):
    print(owner, sum(n.values()), sizes[owner], sorted(n.items()))
assert sum(counts.values(),Counter())==Counter(extent=23,open=206,placed=2,raw=1379,reloc=8732)
assert sum(sizes.values())==7011348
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
