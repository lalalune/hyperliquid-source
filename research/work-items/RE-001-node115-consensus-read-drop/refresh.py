"""RE-001 #3929. Recompare eight-component review against a fixed registry. MIT."""
from pathlib import Path
from collections import Counter, defaultdict
from functools import lru_cache
import json,csv,sys,subprocess
sys.path[:0]=['tools','research/work-items/RE-001-node115-consensus-timeout-chain']
import compare_chain as c
from byte_progress import load_registry,compare
BASE = "09c885f002e7a0ffc04ccbfea3f1c901a2dc84b1"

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
if not (c.sha(roster.read_bytes()) == "ef68befb292add969360573dda125fef7414a05c2abfc323953ac7b192757464"):
    raise AssertionError()
img=c.Image(c.TARGET.read_bytes())
if not (c.sha(img.data)==c.SHA):
    raise AssertionError()
ends=dict(c.load_fdes(img.data))
reg=load_registry(index)
print("node 115", c.SHA)
digest = c.sha(json.dumps(reg, sort_keys=True, separators=(",",":")).encode())
if not (digest == "0925e30cd15dd2811ad43cb7ee41644f6fb287dc71abd079ad4127ca65623993"):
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
if not (prior[0x141b1e0]['review_status'] == "reloc"):
    raise AssertionError()
print("interior", hex(0x141b1ff), w[0x141b1ff]['id'], rows[0x141b1ff])

# Preserve the previous explicit reassignment of three runtime and five
# transport reader helpers. Quarantine the three new out-of-lane labels.
outside = {a for a in rows if w[a]['component'] not in comps}
if not (outside == {0x3bfbef0, 0x5a11970, 0x5a11b80}):
    raise AssertionError()
for a in sorted(outside):
    if not (prior[a]['basis'] == "location" and prior[a]['review_status'] == "open"):
        raise AssertionError()
    print("held", hex(a), w[a]["id"], w[a]["component"], rows[a])
members = (prior.keys() | extra) - outside
if not (len(members) == 10318 and len(extra) == 246):
    raise AssertionError()
if not (not any(a in members for a in partial | outside)):
    raise AssertionError()
# Check writable data and GOT slots as well as the read-only table scan.
relative = defaultdict(set)
for slot, fn in img.relative.items():
    if fn in members:
        relative[fn].add(slot)
if not (all(slots[a] <= relative[a] for a in members)):
    raise AssertionError()
if not ({a for a in extra if not inc[a]} == {0x15689d0}):
    raise AssertionError()
if not (0x64f0190 in relative[0x15689d0] and img.within(0x64f0190, ".data")):
    raise AssertionError()
if not (0x22ed900 < 0x22edebf < 0x22ee033 < ends[0x22ed900]):
    raise AssertionError()
if not (c.read(img,0x22edebf,21).hex() == "8b05e322200485c00f85660100000f1005c4222004"):
    raise AssertionError()
if not (c.read(img,0x22ee033,7).hex() == "488d0556212004"):
    raise AssertionError()
if not (all(inc[a] or relative[a] for a in extra)):
    raise AssertionError()

def label(d):
    if d in members:
        return "review"
    if d in w:
        return w[d].get("dependency", "other/" + w[d]["component"])
    return "unregistered"

print("recompared", len(rows), sorted(Counter(x[0] for x in rows.values()).items()))
print("new", len(extra), "incoming", sum(bool(inc[a]) for a in extra),
      "relative", sum(bool(relative[a]) for a in extra), "locations", sum(bool(loc[a]) for a in extra))
for a in sorted(extra):
    if not inc[a]:
        print("no incoming", hex(a), w[a]['id'], [hex(s) for s in sorted(relative[a])], sorted(loc[a])[:2],
              sorted(edges[a])[:2])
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
        owner = prev["component"] if prev else w[a]["component"]
        basis = prev["basis"] if prev else "additional registry"
        if a in rows:
            status, size, raw, fixed = rows[a]
            item = w[a]
            key, reg_owner = item["id"], item["component"]
            if owner != reg_owner:
                if not (basis == "reader-from-" + reg_owner and owner == "foundation"):
                    raise AssertionError()
                readers[reg_owner] += 1
            if prev and status != prev["review_status"]:
                if not (prev["review_status"] == "open" and status in ("raw", "reloc")):
                    raise AssertionError()
                changed[owner] += 1
            if status == "extent":
                raw = fixed = "-"
        else:
            status, key = prev["review_status"], prev["window_or_packet"]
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
if not (changed == Counter(serialization=42, foundation=17, consensus=2)):
    raise AssertionError()
print("new comparisons on previously open intervals", sorted(changed.items()))
for owner, n in sorted(counts.items()):
    print(owner, sum(n.values()), sizes[owner], sorted(n.items()))
if not (sum(counts.values(), Counter()) == Counter(raw=1378, reloc=8708, extent=23, open=207, placed=2)):
    raise AssertionError()
if not (sum(sizes.values()) == 6992944):
    raise AssertionError()
print("total", len(members), sum(sizes.values()), sorted(sum(counts.values(), Counter()).items()))
print("edge boundary", sorted((key,len(values)) for key,values in boundary.items()))
print("reference families", len({strict[a] for a in members}),
      "unresolved", sum(unresolved[a] for a in members), "indirect", sum(indirect[a] for a in members))
for name in ("review.tsv", "edges.jsonl"):
    print(name, c.sha((output/name).read_bytes()))
