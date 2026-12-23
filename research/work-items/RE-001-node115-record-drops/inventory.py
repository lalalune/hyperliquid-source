"""Eight-component snapshot after separating the 153-byte database row drops."""
import csv
import json
from collections import Counter
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
LEAF = Path("research/work-items/RE-001-node115-leaf-receivers")
FIELDS = LEAF.with_name("RE-001-node115-bound-fields")
BASE = "2a6a8456035edce8018bdf127da070c4a8f8ebea"
old, index, out = map(Path, sys.argv[1:])
out.mkdir(exist_ok=True, parents=True)
sys.argv = [str(LEAF/"review.py"), str(old), str(out/"prior")]
ctx = runpy.run_path(sys.argv[0])
assert (out/"prior/members.tsv").read_bytes() == (LEAF/"members.tsv").read_bytes()
check, c, ends = (ctx[k] for k in ("check", "c", "ends"))
reg = ctx["load_registry"](index)
assert c.sha(json.dumps(reg,sort_keys=True,separators=(',',':')).encode()) == "97422224f6ec02bbf5dbfe9c8c307d767f29471679685e5706630062bc39fc59"
windows = {r['start']:r for r in reg['windows'] if r['target']=='node115'}
pins = reg["evidence_sha256"].copy()
for path, count in [(LEAF,1), (FIELDS,14), (HERE,4)]:
    data = (path/"census.json").read_bytes()
    doc = json.loads(data)
    assert doc["target_sha256"] == c.SHA
    build = runpy.run_path(str(path/"census.py"))["build_delta"]
    delta = build(doc["records"], c.sha((path/"bodies.bin").read_bytes()), c.sha(data))
    assert len(delta["windows"]) == count
    for r in delta["windows"]:
        assert r["start"] not in windows
        windows[r["start"]] = r
    pins.update(delta["evidence_sha256"])
check.__globals__.update(BASE=BASE, pins=pins)
for name in ("fetch","doc"):
    ctx[name].cache_clear()
print('record drops', BASE, c.SHA)
inc, edges, rel = (ctx[k] for k in ("inc", "edges", "relative"))
held = set()
with (out/'shared.tsv').open('w') as stream:
    tab = csv.writer(stream,delimiter='\t',lineterminator='\n')
    tab.writerow("start end owner registration kind writer tree incoming relative family binding".split())
    for r in sorted(doc["records"]+doc["prior"],key=lambda r:r['start']):
        v = r['start']
        w = windows[v]
        assert ends[v] == w['end'] == r['end']
        assert r['target_body_sha256'] == w['target_body_sha256']
        assert check(w)[0] in ('raw','reloc')
        role = 'row' if 'record..Row' in r['symbol'] else 'helper'
        if role == 'row':
            held.add(v)
            assert 'dependency' not in w
        else:
            assert w.get('dependency') in ('rust-core','rust-alloc')
        tab.writerow([hex(v),hex(ends[v]),w.get('dependency',w['component']),w['id'],role,
                      *[r['bindings'][j]['destination'] if role=='row' else '-' for j in (2,3)],
                      ','.join(map(hex,sorted(inc[v]))),','.join(map(hex,sorted(rel[v]))),
                      hex(ctx['family'][v]),hex(ctx['strict'][v])])
print('shared rows', sorted(Counter(windows[v]['component'] for v in held).items()),
      'bindings', len({ctx['strict'][v] for v in held}))
assert len(held)==31
# Keep the earlier packet's non-registry evidence and three open parent roots.
members = {v:r for v,r in ctx["members"].items() if v not in windows}
for v in (0x2b7f5b0,0x54423c0,0x3d2a000):
    assert v not in windows
    members[v] = ('abci','root-caller','open','-','-','-','bound-fields/parents+census')
for v,w in windows.items():
    if w.get('dependency') or w['component'] not in ctx['components'] or v in held or v in ctx['held'] or v==0x141b1ff:
        continue
    assert ends[v] == w['end'] and v not in members
    owner, basis = ctx['members'].get(v,(w['component'],'registry'))[:2]
    if not basis.startswith('reader-from-'):
        owner = w['component']
    status,n,raw,fixed = check(w)
    if status=='raw' and ('prior_candidate' in w or 'placed' in w['source']['path']):
        status='raw-flagged'
    members[v] = owner,basis,status,n,raw,fixed,w['id']
assert not held.intersection(members)
with (out/'members.tsv').open('w') as stream, (out/'edges.jsonl').open('w') as graph:
    tab = csv.writer(stream,delimiter='\t',lineterminator='\n')
    tab.writerow("start end component basis status source_size raw fixed evidence family binding".split())
    last = 0
    for v,row in sorted(members.items()):
        assert last <= v < ends[v] and (inc[v] or rel[v] or ctx['entries'][v])
        last = ends[v]
        tab.writerow([hex(v),hex(last),*row,hex(ctx['family'][v]),hex(ctx['strict'][v])])
        record = dict(start=v, incoming=sorted(inc[v]), outgoing=sorted(edges[v]), relative=sorted(rel[v]),
                      locations=sorted(ctx['loc'][v]), entries=sorted(ctx['entries'][v]), literals=sorted(ctx['strings'][v]))
        print(json.dumps(record,sort_keys=True,separators=(',',':')),file=graph)
for comp in sorted(ctx['components'])+['all']:
    rows = {v for v,r in members.items() if comp=='all' or r[0]==comp}
    external = {d for v in rows for pc,k,d,slot in edges[v] if d not in members and d not in windows}
    counts = Counter(members[v][2] for v in rows)
    aligned = sum(counts[k] for k in ['raw','raw-flagged','reloc'])
    print(comp,len(rows),aligned,len(rows)-aligned,len(external),sum(ctx['unresolved'][v] for v in rows),
          sum(ctx['indirect'][v] for v in rows),sorted(counts.items()))
for name in ('members.tsv','edges.jsonl','shared.tsv'):
    print(name,c.sha((out/name).read_bytes()))
